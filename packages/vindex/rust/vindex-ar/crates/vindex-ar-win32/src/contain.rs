//! OS containment primitives: PID-fenced process control and timed host isolation.
//!
//! Windows uses `OpenProcess` + `GetProcessTimes` + `NtSuspendProcess`/`TerminateProcess` for
//! the kill fence and `netsh advfirewall` for isolation. Linux uses `/proc` + `kill(1)` and
//! an nftables output table. Both paths expose the same narrow bounds to the caller.

use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePolicy {
    pub profile: String,
    pub inbound: String,
    pub outbound: String,
}

pub const MAX_MANAGER_ADDRS: usize = 32;
pub const MAX_CONF_BYTES: u64 = 2 * 1024 * 1024;

/// Parse `<client><server><address>` values from a Wazuh agent `ossec.conf` and resolve
/// hostnames to IPv4/IPv6 addresses. Never accepts shell metacharacters.
pub fn manager_addresses(conf_path: &Path) -> Result<Vec<String>, &'static str> {
    let file = std::fs::File::open(conf_path).map_err(|_| "manager_config_unreadable")?;
    let meta = file.metadata().map_err(|_| "manager_config_unreadable")?;
    if !meta.is_file() || meta.len() > MAX_CONF_BYTES {
        return Err("manager_config_invalid");
    }
    let mut buf = Vec::new();
    use std::io::Read;
    file.take(MAX_CONF_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|_| "manager_config_unreadable")?;
    if buf.len() as u64 > MAX_CONF_BYTES {
        return Err("manager_config_oversized");
    }
    let text = String::from_utf8_lossy(&buf);
    let mut hosts: Vec<String> = Vec::new();
    let mut rest = text.as_ref();
    while let Some(start) = rest.find("<address>") {
        let after = &rest[start + "<address>".len()..];
        let Some(end) = after.find("</address>") else {
            break;
        };
        let raw = after[..end].trim();
        if !raw.is_empty()
            && raw.len() <= 255
            && raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':' | b'_'))
        {
            let lowered = raw.to_ascii_lowercase();
            if !hosts.contains(&lowered) {
                hosts.push(lowered);
            }
        }
        rest = &after[end + "</address>".len()..];
        if hosts.len() >= 8 {
            break;
        }
    }
    let mut out: Vec<String> = Vec::new();
    for host in hosts {
        if let Ok(ip) = host.parse::<std::net::IpAddr>() {
            if !ip.is_unspecified() {
                let text = ip.to_string();
                if !out.contains(&text) {
                    out.push(text);
                }
            }
            continue;
        }
        if let Ok(resolved) = (host.as_str(), 1514u16).to_socket_addrs() {
            for addr in resolved.take(8) {
                let text = addr.ip().to_string();
                if !out.contains(&text) {
                    out.push(text);
                }
            }
        }
    }
    out.truncate(MAX_MANAGER_ADDRS);
    if out.is_empty() {
        return Err("manager_addresses_unavailable");
    }
    Ok(out)
}

use std::net::ToSocketAddrs;

#[cfg(windows)]
mod win {
    use super::ProfilePolicy;
    use crate::process::{
        collect_toolhelp_entries, is_protected_process_name, query_process_image,
    };
    use crate::util::OwnedWinHandle;
    use std::collections::BTreeMap;
    use std::mem::zeroed;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use windows_sys::Win32::Foundation::{FALSE, FILETIME, HANDLE};
    use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, TerminateProcess, WaitForSingleObject,
        PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE,
    };

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const MAX_NETSH_OUTPUT: usize = 65_536;

    #[link(name = "ntdll")]
    extern "system" {
        fn NtSuspendProcess(process_handle: HANDLE) -> i32;
        fn NtResumeProcess(process_handle: HANDLE) -> i32;
    }

    const PROTECTED_BASENAMES: &[&str] = &[
        "system",
        "registry",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "winlogon.exe",
        "services.exe",
        "lsass.exe",
        "lsaiso.exe",
        "svchost.exe",
        "dwm.exe",
        "fontdrvhost.exe",
        "sihost.exe",
        "explorer.exe",
        "conhost.exe",
        "dllhost.exe",
        "taskhostw.exe",
        "runtimebroker.exe",
        "spoolsv.exe",
        "searchindexer.exe",
        "audiodg.exe",
        "werfault.exe",
        "trustedinstaller.exe",
        "tiworker.exe",
        "wuauclt.exe",
        "msiexec.exe",
        "w3wp.exe",
        "sqlservr.exe",
        "mysqld.exe",
        "postgres.exe",
        "mongod.exe",
        "inetinfo.exe",
        "dns.exe",
        "ntds.exe",
        "vds.exe",
        "vssvc.exe",
        "wbengine.exe",
        "vmms.exe",
        "vmwp.exe",
        "sysmon.exe",
        "sysmon64.exe",
        "sysmon64a.exe",
        "msmpeng.exe",
        "nissrv.exe",
        "securityhealthservice.exe",
        "senseir.exe",
        "mssense.exe",
        "wazuh-agent.exe",
        "ossec-agent.exe",
        "vindex-agent.exe",
        "vindex-ar.exe",
        "osqueryd.exe",
    ];

    const PROTECTED_ROOTS: &[&str] = &[
        r"c:\program files\windows defender\",
        r"c:\program files (x86)\windows defender\",
        r"c:\programdata\microsoft\windows defender\",
        r"c:\program files\ossec-agent\",
        r"c:\program files (x86)\ossec-agent\",
        r"c:\program files\vindex\",
        r"c:\programdata\vindex\",
    ];

    fn base_lower(name_or_path: &str) -> String {
        name_or_path
            .trim()
            .trim_matches('"')
            .rsplit(['\\', '/'])
            .next()
            .unwrap_or(name_or_path)
            .to_ascii_lowercase()
    }

    pub fn is_protected_kill_target(name_or_path: &str, image_path: &str) -> bool {
        let name = base_lower(name_or_path);
        let image = base_lower(image_path);
        if PROTECTED_BASENAMES.contains(&name.as_str())
            || PROTECTED_BASENAMES.contains(&image.as_str())
        {
            return true;
        }
        if is_protected_process_name(&name) || is_protected_process_name(&image) {
            return true;
        }
        let path = image_path.to_ascii_lowercase();
        PROTECTED_ROOTS.iter().any(|root| path.starts_with(root))
    }

    fn filetime_to_u64(value: FILETIME) -> u64 {
        ((value.dwHighDateTime as u64) << 32) | value.dwLowDateTime as u64
    }

    #[allow(unsafe_code)]
    fn create_time_of(handle: HANDLE) -> Option<u64> {
        unsafe {
            let mut creation: FILETIME = zeroed();
            let mut exit: FILETIME = zeroed();
            let mut kernel: FILETIME = zeroed();
            let mut user: FILETIME = zeroed();
            if GetProcessTimes(handle, &mut creation, &mut exit, &mut kernel, &mut user) == 0 {
                return None;
            }
            Some(filetime_to_u64(creation))
        }
    }

    #[allow(unsafe_code)]
    pub fn process_create_time_100ns(pid: u32) -> Option<u64> {
        if pid == 0 {
            return None;
        }
        let handle = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if handle.is_null() {
            return None;
        }
        let owned = OwnedWinHandle(handle);
        create_time_of(owned.0)
    }

    #[allow(unsafe_code)]
    pub fn process_ancestors(pid: u32, max: usize) -> Vec<u32> {
        let Ok((rows, _)) = collect_toolhelp_entries() else {
            return Vec::new();
        };
        let mut by_pid: BTreeMap<u32, u32> = BTreeMap::new();
        for (child, parent, _) in rows {
            by_pid.entry(child).or_insert(parent);
        }
        let mut out = Vec::new();
        let mut cur = pid;
        for _ in 0..max {
            let Some(&parent) = by_pid.get(&cur) else {
                break;
            };
            if parent == 0 || parent == cur || out.contains(&parent) {
                break;
            }
            out.push(parent);
            cur = parent;
        }
        out
    }

    #[allow(unsafe_code)]
    pub fn suspend_process_fenced(pid: u32, expected_ct: u64) -> Result<(), &'static str> {
        let handle = unsafe {
            OpenProcess(
                PROCESS_SUSPEND_RESUME | PROCESS_QUERY_LIMITED_INFORMATION,
                FALSE,
                pid,
            )
        };
        if handle.is_null() {
            return Err("process_open_failed");
        }
        let owned = OwnedWinHandle(handle);
        if create_time_of(owned.0) != Some(expected_ct) {
            return Err("pid_reused_or_exited");
        }
        if unsafe { NtSuspendProcess(owned.0) } < 0 {
            return Err("suspend_failed");
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub fn resume_process(pid: u32) -> Result<(), &'static str> {
        let handle = unsafe { OpenProcess(PROCESS_SUSPEND_RESUME, FALSE, pid) };
        if handle.is_null() {
            return Err("process_open_failed");
        }
        let owned = OwnedWinHandle(handle);
        if unsafe { NtResumeProcess(owned.0) } < 0 {
            return Err("resume_failed");
        }
        Ok(())
    }

    #[allow(unsafe_code)]
    pub fn terminate_process_fenced(
        pid: u32,
        expected_ct: Option<u64>,
    ) -> Result<(), &'static str> {
        let handle = unsafe {
            OpenProcess(
                PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
                FALSE,
                pid,
            )
        };
        if handle.is_null() {
            return Err("process_open_failed");
        }
        let owned = OwnedWinHandle(handle);
        if let Some(expected) = expected_ct {
            if create_time_of(owned.0) != Some(expected) {
                return Err("pid_reused_or_exited");
            }
        }
        if unsafe { TerminateProcess(owned.0, 1) } == 0 {
            return Err("terminate_failed");
        }
        let _ = unsafe { WaitForSingleObject(owned.0, 2_000) };
        Ok(())
    }

    fn netsh_path() -> std::path::PathBuf {
        let root = std::env::var_os("SystemRoot")
            .unwrap_or_else(|| std::ffi::OsString::from(r"C:\Windows"));
        std::path::PathBuf::from(root)
            .join("System32")
            .join("netsh.exe")
    }

    fn run_netsh(args: &[&str]) -> Result<String, &'static str> {
        let output = Command::new(netsh_path())
            .args(args)
            .creation_flags(CREATE_NO_WINDOW)
            .output()
            .map_err(|_| "netsh_unavailable")?;
        let mut text = String::from_utf8_lossy(&output.stdout).into_owned();
        if text.len() > MAX_NETSH_OUTPUT {
            text.truncate(MAX_NETSH_OUTPUT);
        }
        if !output.status.success() {
            return Err("netsh_failed");
        }
        Ok(text)
    }

    pub fn capture_profile_policies() -> Result<Vec<ProfilePolicy>, &'static str> {
        let text = run_netsh(&["advfirewall", "show", "allprofiles", "firewallpolicy"])?;
        let mut out: Vec<ProfilePolicy> = Vec::new();
        let mut profile: Option<String> = None;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.ends_with("Profile Settings:") {
                let name = trimmed
                    .split_whitespace()
                    .next()
                    .unwrap_or("")
                    .to_ascii_lowercase();
                if matches!(name.as_str(), "domain" | "private" | "public") {
                    profile = Some(name);
                }
                continue;
            }
            if trimmed.starts_with("Firewall Policy") {
                let value = trimmed
                    .trim_start_matches("Firewall Policy")
                    .trim()
                    .to_ascii_lowercase();
                let mut parts = value.split(',');
                let inbound = parts.next().unwrap_or("").trim();
                let outbound = parts.next().unwrap_or("").trim();
                if !matches!(inbound, "blockinbound" | "allowinbound")
                    || !matches!(outbound, "blockoutbound" | "allowoutbound")
                {
                    return Err("firewall_policy_unparsed");
                }
                if let Some(name) = profile.clone() {
                    out.push(ProfilePolicy {
                        profile: name,
                        inbound: inbound.to_string(),
                        outbound: outbound.to_string(),
                    });
                }
            }
        }
        if out.len() != 3 {
            return Err("firewall_policy_unparsed");
        }
        Ok(out)
    }

    fn firewall_enabled() -> Result<(), &'static str> {
        let text = run_netsh(&["advfirewall", "show", "allprofiles", "state"])?;
        let on = text
            .lines()
            .map(|line| line.trim().to_ascii_lowercase())
            .filter(|line| line.starts_with("state") && line.ends_with("on"))
            .count();
        if on < 3 {
            return Err("firewall_disabled");
        }
        Ok(())
    }

    pub fn apply_isolation(
        rule_group: &str,
        manager_ips: &[String],
    ) -> Result<usize, &'static str> {
        firewall_enabled()?;
        let mut applied = 0usize;
        let manager_rule = format!("name={rule_group}-manager");
        let remote = manager_ips.join(",");
        run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &manager_rule,
            "dir=out",
            "action=allow",
            &format!("remoteip={remote}"),
            "profile=any",
            "enable=yes",
        ])?;
        applied += 1;
        for (suffix, proto, port) in [
            ("dns-udp", "udp", "remoteport=53"),
            ("dns-tcp", "tcp", "remoteport=53"),
        ] {
            run_netsh(&[
                "advfirewall",
                "firewall",
                "add",
                "rule",
                &format!("name={rule_group}-{suffix}"),
                "dir=out",
                "action=allow",
                &format!("protocol={proto}"),
                port,
                "profile=any",
                "enable=yes",
            ])?;
            applied += 1;
        }
        run_netsh(&[
            "advfirewall",
            "firewall",
            "add",
            "rule",
            &format!("name={rule_group}-dhcp"),
            "dir=out",
            "action=allow",
            "protocol=udp",
            "localport=68",
            "remoteport=67",
            "profile=any",
            "enable=yes",
        ])?;
        applied += 1;

        let profiles = capture_profile_policies()?;
        for profile in &profiles {
            let policy = format!("{},blockoutbound", profile.inbound);
            run_netsh(&[
                "advfirewall",
                "set",
                &format!("{}profile", profile.profile),
                "firewallpolicy",
                &policy,
            ])?;
        }
        Ok(applied)
    }

    pub fn revert_isolation(
        rule_group: &str,
        previous: &[ProfilePolicy],
    ) -> Result<(), &'static str> {
        for profile in previous {
            let policy = format!("{},{}", profile.inbound, profile.outbound);
            run_netsh(&[
                "advfirewall",
                "set",
                &format!("{}profile", profile.profile),
                "firewallpolicy",
                &policy,
            ])?;
        }
        for suffix in ["manager", "dns-udp", "dns-tcp", "dhcp"] {
            let _ = run_netsh(&[
                "advfirewall",
                "firewall",
                "delete",
                "rule",
                &format!("name={rule_group}-{suffix}"),
                "profile=any",
            ]);
        }
        Ok(())
    }

    pub fn isolation_mode() -> &'static str {
        "windows_firewall"
    }

    pub fn capture() -> Result<Vec<ProfilePolicy>, &'static str> {
        capture_profile_policies()
    }
}

#[cfg(not(windows))]
mod posix {
    use super::ProfilePolicy;
    use std::io::Write;
    use std::net::IpAddr;
    use std::process::{Command, Stdio};

    pub fn is_protected_kill_target(name_or_path: &str, image_path: &str) -> bool {
        let name = name_or_path
            .trim()
            .rsplit('/')
            .next()
            .unwrap_or(name_or_path)
            .to_ascii_lowercase();
        let image = image_path.to_ascii_lowercase();
        let protected = [
            "init",
            "systemd",
            "systemd-journald",
            "systemd-udevd",
            "systemd-logind",
            "systemd-networkd",
            "systemd-resolved",
            "dbus-daemon",
            "sshd",
            "auditd",
            "rsyslogd",
            "cron",
            "crond",
            "dockerd",
            "containerd",
            "postgres",
            "mysqld",
            "nginx",
            "apache2",
            "httpd",
            "wazuh-agentd",
            "wazuh-syscheckd",
            "wazuh-logcollector",
            "wazuh-execd",
            "wazuh-modulesd",
            "osqueryd",
            "vindex-agent",
            "vindex-ar",
        ];
        protected.contains(&name.as_str())
            || protected.contains(&image.as_str())
            || image.contains("/var/ossec/")
            || image.contains("/opt/vindex/")
            || image.contains("/library/ossec/")
    }

    pub fn process_create_time_100ns(_pid: u32) -> Option<u64> {
        None
    }

    pub fn process_ancestors(_pid: u32, _max: usize) -> Vec<u32> {
        Vec::new()
    }

    pub fn suspend_process_fenced(_pid: u32, _expected_ct: u64) -> Result<(), &'static str> {
        Err("windows_only_action")
    }

    pub fn resume_process(_pid: u32) -> Result<(), &'static str> {
        Err("windows_only_action")
    }

    pub fn terminate_process_fenced(
        _pid: u32,
        _expected_ct: Option<u64>,
    ) -> Result<(), &'static str> {
        Err("windows_only_action")
    }

    fn table_name(rule_group: &str) -> String {
        format!(
            "vindex_iso_{}",
            rule_group.rsplit('-').next().unwrap_or("x")
        )
    }

    pub(super) fn nft_script(rule_group: &str, manager_ips: &[String]) -> Result<String, &'static str> {
        let mut v4: Vec<String> = Vec::new();
        let mut v6: Vec<String> = Vec::new();
        for raw in manager_ips {
            let ip: IpAddr = raw.parse().map_err(|_| "invalid_manager_address")?;
            match ip {
                IpAddr::V4(addr) => v4.push(addr.to_string()),
                IpAddr::V6(addr) => v6.push(addr.to_string()),
            }
        }
        if v4.is_empty() && v6.is_empty() {
            return Err("manager_addresses_unavailable");
        }
        let mut script = format!(
            "table inet {} {{\n  chain output {{\n    type filter hook output priority 0; policy accept;\n    oifname \"lo\" accept\n",
            table_name(rule_group)
        );
        if !v4.is_empty() {
            script.push_str(&format!("    ip daddr {{ {} }} accept\n", v4.join(", ")));
        }
        if !v6.is_empty() {
            script.push_str(&format!("    ip6 daddr {{ {} }} accept\n", v6.join(", ")));
        }
        script.push_str(
            "    udp dport 53 accept\n    tcp dport 53 accept\n    udp sport 68 udp dport 67 accept\n    drop\n  }\n}\n",
        );
        Ok(script)
    }

    fn nft_path() -> &'static str {
        for candidate in ["/usr/sbin/nft", "/sbin/nft", "/usr/bin/nft"] {
            if std::path::Path::new(candidate).is_file() {
                return candidate;
            }
        }
        "nft"
    }

    fn run_nft(rule_group: &str, manager_ips: &[String]) -> Result<(), &'static str> {
        let script = nft_script(rule_group, manager_ips)?;
        let mut child = Command::new(nft_path())
            .args(["-f", "-"])
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| "nft_unavailable")?;
        if let Some(stdin) = child.stdin.as_mut() {
            stdin
                .write_all(script.as_bytes())
                .map_err(|_| "nft_write_failed")?;
        }
        let status = child.wait().map_err(|_| "nft_failed")?;
        if !status.success() {
            return Err("nft_failed");
        }
        Ok(())
    }

    pub fn apply_isolation(
        rule_group: &str,
        manager_ips: &[String],
    ) -> Result<usize, &'static str> {
        run_nft(rule_group, manager_ips)?;
        Ok(6)
    }

    pub fn revert_isolation(
        rule_group: &str,
        _previous: &[ProfilePolicy],
    ) -> Result<(), &'static str> {
        let _ = Command::new(nft_path())
            .args(["delete", "table", "inet", &table_name(rule_group)])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        Ok(())
    }

    pub fn isolation_mode() -> &'static str {
        "linux_nftables"
    }

    pub fn capture() -> Result<Vec<ProfilePolicy>, &'static str> {
        Ok(Vec::new())
    }
}

#[cfg(windows)]
pub use win::{
    apply_isolation, capture as isolation_capture, is_protected_kill_target, isolation_mode,
    process_ancestors, process_create_time_100ns, resume_process, revert_isolation,
    suspend_process_fenced, terminate_process_fenced,
};

#[cfg(not(windows))]
pub use posix::{
    apply_isolation, capture as isolation_capture, is_protected_kill_target, isolation_mode,
    process_ancestors, process_create_time_100ns, resume_process, revert_isolation,
    suspend_process_fenced, terminate_process_fenced,
};

#[cfg(all(test, not(windows)))]
mod posix_tests {
    use super::posix::nft_script;

    #[test]
    fn nft_script_allows_manager_dns_and_dhcp_then_drops() {
        let script = nft_script(
            "vindex-isolate-0011aabb",
            &["192.0.2.10".to_string(), "2001:db8::1".to_string()],
        )
        .expect("script");
        assert!(script.contains("table inet vindex_iso_0011aabb"));
        assert!(script.contains("ip daddr { 192.0.2.10 } accept"));
        assert!(script.contains("ip6 daddr { 2001:db8::1 } accept"));
        assert!(script.contains("udp dport 53 accept"));
        assert!(script.contains("tcp dport 53 accept"));
        assert!(script.contains("udp sport 68 udp dport 67 accept"));
        assert!(script.trim_end().ends_with('}'));
        assert!(script.contains("    drop\n"));
        assert!(nft_script("x", &[]).is_err());
        assert!(nft_script("x", &["not-an-ip".to_string()]).is_err());
    }
}
