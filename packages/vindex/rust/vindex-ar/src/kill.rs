//! Signature-gated process-tree containment (`kill_process_tree`).
//!
//! The server's policy evaluator already refuses protected targets and missing PID fences.
//! This module is the endpoint's independent second layer: it re-checks the fence, refuses
//! S0 system/sensor/agent processes and self-ancestors, freezes the tree before capture and
//! terminates child-first. Every step is bounded; a partial kill reports `failed_pids`.

use crate::receipt::{redact_cmdline, sanitize_field, ProcessNodeReceipt, SocketReceipt};
use crate::EndpointHost;
use std::collections::BTreeMap;
use vindex_ar_win32::ProcessTreeNode;

pub const MAX_KILL_TREE_PROCS: usize = 32;
pub const MAX_KILL_TREE_DEPTH: u8 = 8;
pub const MAX_KILL_SOCKETS: usize = 64;
pub const MAX_KILL_ANCESTORS: usize = 16;

/// OCSF `process.created_time` is Unix milliseconds, so the server's signed fence is a
/// FILETIME truncated to 1 ms. Compare at that precision (a PID reused inside 1 ms is not a
/// practical race), never demand the sub-millisecond ticks the server cannot sign.
pub fn fence_matches(actual_ct: u64, expected_ct: u64) -> bool {
    actual_ct.abs_diff(expected_ct) <= 10_000
}

#[derive(Debug, Clone)]
pub struct KillReport {
    pub pid: u32,
    pub create_time_100ns: u64,
    pub image: String,
    pub process_name: String,
    pub killed_pids: Vec<u32>,
    pub failed_pids: Vec<u32>,
    pub processes: Vec<ProcessNodeReceipt>,
    pub processes_truncated: bool,
    pub sockets: Vec<SocketReceipt>,
    pub sockets_truncated: bool,
}

fn basename_of(path: &str) -> String {
    let base = path.rsplit(['\\', '/']).next().unwrap_or(path);
    sanitize_field(base, 256)
}

fn node_receipt(node: &ProcessTreeNode) -> ProcessNodeReceipt {
    let entry = &node.entry;
    let name = if !entry.exe_name.is_empty() {
        sanitize_field(&entry.exe_name, 256)
    } else {
        basename_of(&entry.image_path)
    };
    ProcessNodeReceipt {
        pid: entry.pid,
        ppid: entry.ppid,
        depth: node.depth,
        relation: node.relation.to_string(),
        name,
        path: sanitize_field(&entry.image_path, 512),
        create_time_100ns: entry.create_time_100ns,
        cmd_line: redact_cmdline(&entry.cmd_line),
        user_sid: sanitize_field(&entry.user_sid, 128),
        integrity: sanitize_field(&entry.integrity, 32),
        integrity_id: entry.integrity_id,
    }
}

fn socket_receipt(socket: &vindex_ar_win32::ProcessSocket) -> SocketReceipt {
    SocketReceipt {
        pid: socket.pid,
        protocol: socket.protocol.to_string(),
        ip_version: socket.ip_version,
        local_ip: sanitize_field(&socket.local_ip, 64),
        local_port: socket.local_port,
        remote_ip: socket.remote_ip.as_ref().map(|ip| sanitize_field(ip, 64)),
        remote_port: socket.remote_port,
        state: socket.state.to_string(),
        state_id: socket.state_id,
        direction_id: socket.direction_id,
    }
}

fn kill_set(nodes: &[ProcessTreeNode]) -> Vec<&ProcessTreeNode> {
    nodes.iter().filter(|n| n.depth >= 0).collect()
}

fn protected_error(host: &dyn EndpointHost, node: &ProcessTreeNode) -> Option<&'static str> {
    let entry = &node.entry;
    if entry.pid <= 4 {
        return Some("protected_target");
    }
    if host.is_protected_endpoint_process(&entry.exe_name, &entry.image_path) {
        return Some("protected_target");
    }
    None
}

/// Execute a PID-fenced kill. Returns a report only after the whole subtree passed the
/// protected-target and fence checks and every kill was attempted.
pub fn kill_process_tree(
    host: &dyn EndpointHost,
    target_pid: u32,
    expected_ct_100ns: u64,
    self_pid: u32,
) -> Result<KillReport, &'static str> {
    if target_pid <= 4 {
        return Err("protected_target");
    }
    if target_pid == self_pid {
        return Err("protected_target");
    }
    let actual_ct = host
        .process_create_time(target_pid)
        .ok_or("pid_reused_or_exited")?;
    if !fence_matches(actual_ct, expected_ct_100ns) {
        return Err("pid_reused_or_exited");
    }
    let self_ancestors: Vec<u32> = host.process_ancestors(self_pid, MAX_KILL_ANCESTORS);
    if self_ancestors.contains(&target_pid) {
        return Err("protected_target");
    }

    // Snapshot #1: refuse a protected target or protected descendant before freezing anything.
    let tree = host.snapshot_process_tree(target_pid, MAX_KILL_TREE_DEPTH, MAX_KILL_TREE_PROCS)?;
    let mut truncated = tree.truncated;
    let mut selected: BTreeMap<u32, ProcessTreeNode> = BTreeMap::new();
    for node in kill_set(&tree.nodes) {
        if self_ancestors.contains(&node.entry.pid) {
            return Err("protected_target");
        }
        if protected_error(host, node).is_some() {
            return Err("protected_target");
        }
        if node.entry.create_time_100ns.is_none() {
            return Err("unverified_target");
        }
        selected.insert(node.entry.pid, (*node).clone());
    }
    if !selected.contains_key(&target_pid) {
        return Err("pid_not_found");
    }

    // Freeze the root first so no new child can be spawned, then re-snapshot and include
    // any child that appeared before the freeze took effect.
    let root_ct = selected
        .get(&target_pid)
        .and_then(|n| n.entry.create_time_100ns)
        .ok_or("unverified_target")?;
    let mut suspended: Vec<u32> = Vec::new();
    if host.suspend_process(target_pid, root_ct).is_err() {
        return Err("suspend_failed");
    }
    suspended.push(target_pid);

    if let Ok(tree2) =
        host.snapshot_process_tree(target_pid, MAX_KILL_TREE_DEPTH, MAX_KILL_TREE_PROCS)
    {
        truncated |= tree2.truncated;
        for node in kill_set(&tree2.nodes) {
            if let Some(existing) = selected.get_mut(&node.entry.pid) {
                *existing = (*node).clone();
                continue;
            }
            if self_ancestors.contains(&node.entry.pid) || protected_error(host, node).is_some() {
                for pid in &suspended {
                    let _ = host.resume_process(*pid);
                }
                return Err("protected_target");
            }
            if node.entry.create_time_100ns.is_none() {
                for pid in &suspended {
                    let _ = host.resume_process(*pid);
                }
                return Err("unverified_target");
            }
            selected.insert(node.entry.pid, (*node).clone());
        }
    }

    // Freeze every descendant that still runs. A failed freeze aborts the whole action and
    // resumes what was frozen, rather than terminating a partially frozen tree.
    for pid in selected.keys().copied() {
        if suspended.contains(&pid) {
            continue;
        }
        let ct = selected
            .get(&pid)
            .and_then(|n| n.entry.create_time_100ns)
            .ok_or("unverified_target")?;
        if host.suspend_process(pid, ct).is_err() {
            for held in &suspended {
                let _ = host.resume_process(*held);
            }
            return Err("suspend_failed");
        }
        suspended.push(pid);
    }

    // Capture live sockets while the tree is still frozen, then terminate child-first.
    let mut pids: Vec<u32> = selected.keys().copied().collect();
    pids.sort_unstable();
    let (mut raw_sockets, mut sockets_truncated) = host
        .list_sockets_for_pids(&pids, MAX_KILL_SOCKETS)
        .unwrap_or_default();
    if raw_sockets.len() > MAX_KILL_SOCKETS {
        raw_sockets.truncate(MAX_KILL_SOCKETS);
        sockets_truncated = true;
    }
    let sockets: Vec<SocketReceipt> = raw_sockets.iter().map(socket_receipt).collect();

    let processes: Vec<ProcessNodeReceipt> = selected.values().map(node_receipt).collect();
    let mut order: Vec<ProcessTreeNode> = selected.into_values().collect();
    order.sort_by_key(|n| std::cmp::Reverse(n.depth));
    let mut killed_pids: Vec<u32> = Vec::new();
    let mut failed_pids: Vec<u32> = Vec::new();
    for node in &order {
        let ct = node.entry.create_time_100ns;
        if host.terminate_process(node.entry.pid, ct).is_ok()
            || host.terminate_process(node.entry.pid, ct).is_ok()
        {
            killed_pids.push(node.entry.pid);
        } else {
            failed_pids.push(node.entry.pid);
            let _ = host.resume_process(node.entry.pid);
        }
    }

    let root = tree
        .nodes
        .iter()
        .find(|n| n.entry.pid == target_pid)
        .map(|n| n.entry.clone());
    let (image, name) = root
        .map(|e| {
            (
                sanitize_field(&e.image_path, 512),
                if e.exe_name.is_empty() {
                    basename_of(&e.image_path)
                } else {
                    sanitize_field(&e.exe_name, 256)
                },
            )
        })
        .unwrap_or_default();

    Ok(KillReport {
        pid: target_pid,
        create_time_100ns: actual_ct,
        image,
        process_name: name,
        killed_pids,
        failed_pids,
        processes,
        processes_truncated: truncated,
        sockets,
        sockets_truncated,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::EndpointHost;
    use std::cell::RefCell;
    use vindex_ar_win32::{
        AuthenticodeInfo, ProcessSnapshotEntry, ProcessSocket, ProcessTreeSnapshot, TcpOwner,
    };

    fn entry(pid: u32, ppid: u32, name: &str, ct: Option<u64>) -> ProcessSnapshotEntry {
        ProcessSnapshotEntry {
            pid,
            ppid,
            exe_name: name.to_string(),
            image_path: format!(r"c:\users\public\{name}"),
            create_time_100ns: ct,
            cmd_line: format!("{name} --run"),
            user_sid: String::new(),
            integrity: String::new(),
            integrity_id: None,
        }
    }

    fn node(pid: u32, ppid: u32, name: &str, depth: i8, relation: &'static str) -> ProcessTreeNode {
        ProcessTreeNode {
            entry: entry(pid, ppid, name, Some(1_000 + pid as u64)),
            depth,
            relation,
        }
    }

    #[derive(Default)]
    struct FakeHost {
        ct: Option<u64>,
        ancestors: Vec<u32>,
        protected: Vec<u32>,
        nodes: Vec<ProcessTreeNode>,
        sockets: Vec<ProcessSocket>,
        suspended: RefCell<Vec<u32>>,
        resumed: RefCell<Vec<u32>>,
        terminated: RefCell<Vec<u32>>,
        fail_terminate: RefCell<Vec<u32>>,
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
        ) -> Result<vindex_ar_win32::ProcessModulesSnapshot, &'static str> {
            Err("unsupported")
        }
        fn snapshot_process_tree(
            &self,
            _pid: u32,
            _depth: u8,
            _max: usize,
        ) -> Result<ProcessTreeSnapshot, &'static str> {
            Ok(ProcessTreeSnapshot {
                nodes: self.nodes.clone(),
                truncated: false,
            })
        }
        fn list_sockets_for_pids(
            &self,
            _pids: &[u32],
            _max: usize,
        ) -> Result<(Vec<ProcessSocket>, bool), &'static str> {
            Ok((self.sockets.clone(), false))
        }
        fn process_create_time(&self, _pid: u32) -> Option<u64> {
            self.ct
        }
        fn process_ancestors(&self, _pid: u32, _max: usize) -> Vec<u32> {
            self.ancestors.clone()
        }
        fn suspend_process(&self, pid: u32, _ct: u64) -> Result<(), &'static str> {
            self.suspended.borrow_mut().push(pid);
            Ok(())
        }
        fn resume_process(&self, pid: u32) -> Result<(), &'static str> {
            self.resumed.borrow_mut().push(pid);
            Ok(())
        }
        fn terminate_process(&self, pid: u32, _ct: Option<u64>) -> Result<(), &'static str> {
            if self.fail_terminate.borrow().contains(&pid) {
                return Err("terminate_failed");
            }
            self.terminated.borrow_mut().push(pid);
            Ok(())
        }
        fn is_protected_endpoint_process(&self, _name: &str, image: &str) -> bool {
            let pid = self
                .nodes
                .iter()
                .find(|n| image.ends_with(&n.entry.image_path))
                .map(|n| n.entry.pid);
            pid.map(|p| self.protected.contains(&p)).unwrap_or(false)
        }
    }

    #[test]
    fn millisecond_fence_tolerance_matches_ocsf_and_still_refuses_reuse() {
        assert!(fence_matches(1_000_123, 1_000_000));
        assert!(fence_matches(1_000_000, 1_000_123));
        assert!(!fence_matches(1_100_000, 1_000_000));
    }

    #[test]
    fn kill_refuses_fence_mismatch_and_protected_targets() {
        let host = FakeHost {
            ct: Some(2_000_000),
            ..FakeHost::default()
        };
        assert_eq!(
            kill_process_tree(&host, 500, 1_000, 42).unwrap_err(),
            "pid_reused_or_exited"
        );
        let host = FakeHost {
            ct: Some(1_000),
            nodes: vec![node(4, 0, "system", 0, "root")],
            ..FakeHost::default()
        };
        assert_eq!(
            kill_process_tree(&host, 4, 1_000, 42).unwrap_err(),
            "protected_target"
        );
        let host = FakeHost {
            ct: Some(1_000),
            nodes: vec![node(500, 0, "lsass.exe", 0, "root")],
            protected: vec![500],
            ..FakeHost::default()
        };
        assert_eq!(
            kill_process_tree(&host, 500, 1_000, 42).unwrap_err(),
            "protected_target"
        );
        // A protected descendant refuses the whole tree before any suspend.
        let host = FakeHost {
            ct: Some(1_000),
            nodes: vec![
                node(500, 0, "payload.exe", 0, "root"),
                node(501, 500, "wazuh-agent.exe", 1, "descendant"),
            ],
            protected: vec![501],
            ..FakeHost::default()
        };
        assert_eq!(
            kill_process_tree(&host, 500, 1_000, 42).unwrap_err(),
            "protected_target"
        );
        assert!(host.suspended.borrow().is_empty());
    }

    #[test]
    fn kill_refuses_self_ancestor_and_unverified_child() {
        let host = FakeHost {
            ct: Some(1_000),
            ancestors: vec![500],
            nodes: vec![node(500, 0, "cmd.exe", 0, "root")],
            ..FakeHost::default()
        };
        assert_eq!(
            kill_process_tree(&host, 500, 1_000, 42).unwrap_err(),
            "protected_target"
        );
        let mut child = node(501, 500, "child.exe", 1, "descendant");
        child.entry.create_time_100ns = None;
        let host = FakeHost {
            ct: Some(1_000),
            nodes: vec![node(500, 0, "cmd.exe", 0, "root"), child],
            ..FakeHost::default()
        };
        assert_eq!(
            kill_process_tree(&host, 500, 1_000, 42).unwrap_err(),
            "unverified_target"
        );
    }

    #[test]
    fn kill_terminates_child_first_and_reports_failed_pids() {
        let host = FakeHost {
            ct: Some(1_000),
            nodes: vec![
                node(500, 0, "payload.exe", 0, "root"),
                node(501, 500, "worker.exe", 1, "descendant"),
                node(502, 500, "helper.exe", 1, "descendant"),
            ],
            sockets: vec![ProcessSocket {
                pid: 501,
                protocol: "tcp",
                ip_version: 4,
                local_ip: "192.0.2.10".to_string(),
                local_port: 50000,
                remote_ip: Some("203.0.113.9".to_string()),
                remote_port: Some(443),
                state: "ESTABLISHED",
                state_id: 1,
                direction_id: 2,
            }],
            ..FakeHost::default()
        };
        host.fail_terminate.borrow_mut().push(501);
        let report = kill_process_tree(&host, 500, 1_000, 42).expect("kill");
        assert_eq!(report.pid, 500);
        assert_eq!(report.killed_pids, vec![502, 500]);
        assert_eq!(report.failed_pids, vec![501]);
        assert_eq!(report.processes.len(), 3);
        assert_eq!(report.sockets.len(), 1);
        let terminated = host.terminated.borrow();
        assert_eq!(&*terminated, &[502, 500]);
        let suspended = host.suspended.borrow();
        assert_eq!(&*suspended, &[500, 501, 502]);
    }
}
