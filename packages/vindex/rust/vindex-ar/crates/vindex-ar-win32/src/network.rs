#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpOwner {
    pub pid: u32,
    pub image_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSocket {
    pub pid: u32,
    pub protocol: &'static str,
    pub ip_version: u8,
    pub local_ip: String,
    pub local_port: u16,
    pub remote_ip: Option<String>,
    pub remote_port: Option<u16>,
    pub state: &'static str,
    pub state_id: u8,
    pub direction_id: u8,
}

/// Map a Windows `MIB_TCP_STATE_*` value to OCSF 5012 `(state, state_id, direction_id)`.
pub fn map_tcp_state_ocsf(win_state: u32) -> (&'static str, u8, u8) {
    match win_state {
        1 => ("CLOSED", 7, 0),
        2 => ("LISTEN", 10, 1),
        3 => ("SYN_SENT", 2, 2),
        4 => ("SYN_RECV", 3, 1),
        5 => ("ESTABLISHED", 1, 0),
        6 => ("FIN_WAIT1", 4, 0),
        7 => ("FIN_WAIT2", 5, 0),
        8 => ("CLOSE_WAIT", 8, 0),
        9 => ("CLOSING", 11, 0),
        10 => ("LAST_ACK", 9, 0),
        11 => ("TIME_WAIT", 6, 0),
        _ => ("UNKNOWN", 0, 0),
    }
}

/// Convert an IpHelper network-byte-order port stored in the low 16 bits of a `u32`.
pub fn ntohs_u32(raw: u32) -> u16 {
    u16::from_be((raw & 0xFFFF) as u16)
}

#[cfg(windows)]
mod imp {
    use super::{map_tcp_state_ocsf, ntohs_u32, ProcessSocket, TcpOwner};
    use crate::process::query_process_image;
    use std::collections::BTreeSet;
    use std::mem::{align_of, offset_of, size_of};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FALSE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_ESTAB, MIB_TCP_STATE_LISTEN,
        MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID, MIB_UDPROW_OWNER_PID,
        MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    const MAX_IPHELPER_TABLE_BYTES: usize = 16 * 1024 * 1024;

    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCPTABLE_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCPROW_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCP6TABLE_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCP6ROW_OWNER_PID>());
    const _: () = assert!(offset_of!(MIB_TCPTABLE_OWNER_PID, table) == size_of::<u32>());
    const _: () = assert!(offset_of!(MIB_TCP6TABLE_OWNER_PID, table) == size_of::<u32>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_UDPTABLE_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_UDPROW_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_UDP6TABLE_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_UDP6ROW_OWNER_PID>());
    const _: () = assert!(offset_of!(MIB_UDPTABLE_OWNER_PID, table) == size_of::<u32>());
    const _: () = assert!(offset_of!(MIB_UDP6TABLE_OWNER_PID, table) == size_of::<u32>());

    #[allow(unsafe_code)]
    fn fetch_tcp_table_aligned(family: u32) -> Result<(Vec<u32>, usize), &'static str> {
        unsafe {
            let mut size: u32 = 0;
            let first =
                GetExtendedTcpTable(null_mut(), &mut size, FALSE, family, TCP_TABLE_OWNER_PID_ALL, 0);
            if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
                return Err("tcp_table_unavailable");
            }
            for _ in 0..2 {
                if size == 0 || (size as usize) > MAX_IPHELPER_TABLE_BYTES {
                    return Err("tcp_table_unavailable");
                }
                let words = (size as usize).div_ceil(size_of::<u32>());
                let mut buf = vec![0u32; words];
                let mut cap_bytes = (words * size_of::<u32>()) as u32;
                let rc = GetExtendedTcpTable(
                    buf.as_mut_ptr().cast(),
                    &mut cap_bytes,
                    FALSE,
                    family,
                    TCP_TABLE_OWNER_PID_ALL,
                    0,
                );
                if rc == 0 {
                    let used = (cap_bytes as usize).min(buf.len() * size_of::<u32>());
                    return Ok((buf, used));
                }
                if rc == ERROR_INSUFFICIENT_BUFFER {
                    size = cap_bytes;
                    continue;
                }
                return Err("tcp_table_unavailable");
            }
            Err("tcp_table_unavailable")
        }
    }

    #[allow(unsafe_code)]
    fn fetch_udp_table_aligned(family: u32) -> Result<(Vec<u32>, usize), &'static str> {
        unsafe {
            let mut size: u32 = 0;
            let first =
                GetExtendedUdpTable(null_mut(), &mut size, FALSE, family, UDP_TABLE_OWNER_PID, 0);
            if first != ERROR_INSUFFICIENT_BUFFER && first != 0 {
                return Err("udp_table_unavailable");
            }
            for _ in 0..2 {
                if size == 0 || (size as usize) > MAX_IPHELPER_TABLE_BYTES {
                    return Err("udp_table_unavailable");
                }
                let words = (size as usize).div_ceil(size_of::<u32>());
                let mut buf = vec![0u32; words];
                let mut cap_bytes = (words * size_of::<u32>()) as u32;
                let rc = GetExtendedUdpTable(
                    buf.as_mut_ptr().cast(),
                    &mut cap_bytes,
                    FALSE,
                    family,
                    UDP_TABLE_OWNER_PID,
                    0,
                );
                if rc == 0 {
                    let used = (cap_bytes as usize).min(buf.len() * size_of::<u32>());
                    return Ok((buf, used));
                }
                if rc == ERROR_INSUFFICIENT_BUFFER {
                    size = cap_bytes;
                    continue;
                }
                return Err("udp_table_unavailable");
            }
            Err("udp_table_unavailable")
        }
    }

    #[allow(unsafe_code)]
    fn find_tcp_pid(target: IpAddr) -> Result<Option<u32>, &'static str> {
        let family = match target {
            IpAddr::V4(_) => AF_INET as u32,
            IpAddr::V6(_) => AF_INET6 as u32,
        };
        let (buf, used_bytes) = fetch_tcp_table_aligned(family)?;
        if used_bytes < size_of::<u32>() || buf.is_empty() {
            return Ok(None);
        }
        let count = buf[0] as usize;
        let payload_bytes = used_bytes.saturating_sub(size_of::<u32>());
        let mut best: Option<(bool, u32)> = None;

        unsafe {
            match target {
                IpAddr::V4(want_v4) => {
                    let max_rows = payload_bytes / size_of::<MIB_TCPROW_OWNER_PID>();
                    let n = count.min(max_rows);
                    let rows = if n == 0 {
                        &[]
                    } else {
                        std::slice::from_raw_parts(
                            buf.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(),
                            n,
                        )
                    };
                    for row in rows {
                        let remote = Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes());
                        if remote == want_v4 && row.dwState != MIB_TCP_STATE_LISTEN as u32 {
                            if row.dwState == MIB_TCP_STATE_ESTAB as u32 {
                                return Ok(Some(row.dwOwningPid));
                            }
                            if best.is_none() {
                                best = Some((false, row.dwOwningPid));
                            }
                        }
                    }
                }
                IpAddr::V6(want_v6) => {
                    let max_rows = payload_bytes / size_of::<MIB_TCP6ROW_OWNER_PID>();
                    let n = count.min(max_rows);
                    let rows = if n == 0 {
                        &[]
                    } else {
                        std::slice::from_raw_parts(
                            buf.as_ptr().add(1).cast::<MIB_TCP6ROW_OWNER_PID>(),
                            n,
                        )
                    };
                    for row in rows {
                        let remote = Ipv6Addr::from(row.ucRemoteAddr);
                        if remote == want_v6 && row.dwState != MIB_TCP_STATE_LISTEN as u32 {
                            if row.dwState == MIB_TCP_STATE_ESTAB as u32 {
                                return Ok(Some(row.dwOwningPid));
                            }
                            if best.is_none() {
                                best = Some((false, row.dwOwningPid));
                            }
                        }
                    }
                }
            }
        }
        Ok(best.map(|(_, pid)| pid))
    }

    pub fn lookup_tcp_owner(target: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
        let Some(pid) = find_tcp_pid(target)? else {
            return Ok(None);
        };
        let Some(image_path) = query_process_image(pid) else {
            return Ok(None);
        };
        Ok(Some(TcpOwner { pid, image_path }))
    }

    #[allow(unsafe_code)]
    fn collect_tcp_v4(
        pid_set: &BTreeSet<u32>,
        out: &mut Vec<ProcessSocket>,
        cap: usize,
        truncated: &mut bool,
    ) -> bool {
        let Ok((buf, used)) = fetch_tcp_table_aligned(AF_INET as u32) else {
            *truncated = true;
            return false;
        };
        if used < size_of::<u32>() || buf.is_empty() {
            return true;
        }
        let max_rows = used.saturating_sub(size_of::<u32>()) / size_of::<MIB_TCPROW_OWNER_PID>();
        let reported = buf[0] as usize;
        if reported > max_rows {
            *truncated = true;
        }
        let n = reported.min(max_rows);
        if n == 0 {
            return true;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(), n)
        };
        for row in rows {
            if !pid_set.contains(&row.dwOwningPid) {
                continue;
            }
            if out.len() >= cap {
                *truncated = true;
                return true;
            }
            let (state, state_id, direction_id) = map_tcp_state_ocsf(row.dwState);
            let is_listen = row.dwState == MIB_TCP_STATE_LISTEN as u32;
            out.push(ProcessSocket {
                pid: row.dwOwningPid,
                protocol: "tcp",
                ip_version: 4,
                local_ip: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port: ntohs_u32(row.dwLocalPort),
                remote_ip: if is_listen {
                    None
                } else {
                    Some(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes()).to_string())
                },
                remote_port: if is_listen {
                    None
                } else {
                    Some(ntohs_u32(row.dwRemotePort))
                },
                state,
                state_id,
                direction_id,
            });
        }
        true
    }

    #[allow(unsafe_code)]
    fn collect_tcp_v6(
        pid_set: &BTreeSet<u32>,
        out: &mut Vec<ProcessSocket>,
        cap: usize,
        truncated: &mut bool,
    ) -> bool {
        let Ok((buf, used)) = fetch_tcp_table_aligned(AF_INET6 as u32) else {
            *truncated = true;
            return false;
        };
        if used < size_of::<u32>() || buf.is_empty() {
            return true;
        }
        let max_rows = used.saturating_sub(size_of::<u32>()) / size_of::<MIB_TCP6ROW_OWNER_PID>();
        let reported = buf[0] as usize;
        if reported > max_rows {
            *truncated = true;
        }
        let n = reported.min(max_rows);
        if n == 0 {
            return true;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_TCP6ROW_OWNER_PID>(), n)
        };
        for row in rows {
            if !pid_set.contains(&row.dwOwningPid) {
                continue;
            }
            if out.len() >= cap {
                *truncated = true;
                return true;
            }
            let (state, state_id, direction_id) = map_tcp_state_ocsf(row.dwState);
            let is_listen = row.dwState == MIB_TCP_STATE_LISTEN as u32;
            out.push(ProcessSocket {
                pid: row.dwOwningPid,
                protocol: "tcp",
                ip_version: 6,
                local_ip: Ipv6Addr::from(row.ucLocalAddr).to_string(),
                local_port: ntohs_u32(row.dwLocalPort),
                remote_ip: if is_listen {
                    None
                } else {
                    Some(Ipv6Addr::from(row.ucRemoteAddr).to_string())
                },
                remote_port: if is_listen {
                    None
                } else {
                    Some(ntohs_u32(row.dwRemotePort))
                },
                state,
                state_id,
                direction_id,
            });
        }
        true
    }

    #[allow(unsafe_code)]
    fn collect_udp_v4(
        pid_set: &BTreeSet<u32>,
        out: &mut Vec<ProcessSocket>,
        cap: usize,
        truncated: &mut bool,
    ) -> bool {
        let Ok((buf, used)) = fetch_udp_table_aligned(AF_INET as u32) else {
            *truncated = true;
            return false;
        };
        if used < size_of::<u32>() || buf.is_empty() {
            return true;
        }
        let max_rows = used.saturating_sub(size_of::<u32>()) / size_of::<MIB_UDPROW_OWNER_PID>();
        let reported = buf[0] as usize;
        if reported > max_rows {
            *truncated = true;
        }
        let n = reported.min(max_rows);
        if n == 0 {
            return true;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_UDPROW_OWNER_PID>(), n)
        };
        for row in rows {
            if !pid_set.contains(&row.dwOwningPid) {
                continue;
            }
            if out.len() >= cap {
                *truncated = true;
                return true;
            }
            out.push(ProcessSocket {
                pid: row.dwOwningPid,
                protocol: "udp",
                ip_version: 4,
                local_ip: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port: ntohs_u32(row.dwLocalPort),
                remote_ip: None,
                remote_port: None,
                state: "BOUND",
                state_id: 99,
                direction_id: 1,
            });
        }
        true
    }

    #[allow(unsafe_code)]
    fn collect_udp_v6(
        pid_set: &BTreeSet<u32>,
        out: &mut Vec<ProcessSocket>,
        cap: usize,
        truncated: &mut bool,
    ) -> bool {
        let Ok((buf, used)) = fetch_udp_table_aligned(AF_INET6 as u32) else {
            *truncated = true;
            return false;
        };
        if used < size_of::<u32>() || buf.is_empty() {
            return true;
        }
        let max_rows = used.saturating_sub(size_of::<u32>()) / size_of::<MIB_UDP6ROW_OWNER_PID>();
        let reported = buf[0] as usize;
        if reported > max_rows {
            *truncated = true;
        }
        let n = reported.min(max_rows);
        if n == 0 {
            return true;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_UDP6ROW_OWNER_PID>(), n)
        };
        for row in rows {
            if !pid_set.contains(&row.dwOwningPid) {
                continue;
            }
            if out.len() >= cap {
                *truncated = true;
                return true;
            }
            out.push(ProcessSocket {
                pid: row.dwOwningPid,
                protocol: "udp",
                ip_version: 6,
                local_ip: Ipv6Addr::from(row.ucLocalAddr).to_string(),
                local_port: ntohs_u32(row.dwLocalPort),
                remote_ip: None,
                remote_port: None,
                state: "BOUND",
                state_id: 99,
                direction_id: 1,
            });
        }
        true
    }

    #[allow(unsafe_code)]
    fn collect_all_listen_tcp_v4(
        out: &mut Vec<ProcessSocket>,
        cap: usize,
        truncated: &mut bool,
    ) -> bool {
        let Ok((buf, used)) = fetch_tcp_table_aligned(AF_INET as u32) else {
            *truncated = true;
            return false;
        };
        if used < size_of::<u32>() || buf.is_empty() {
            return true;
        }
        let max_rows = used.saturating_sub(size_of::<u32>()) / size_of::<MIB_TCPROW_OWNER_PID>();
        let reported = buf[0] as usize;
        if reported > max_rows {
            *truncated = true;
        }
        let n = reported.min(max_rows);
        if n == 0 {
            return true;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_TCPROW_OWNER_PID>(), n)
        };
        for row in rows {
            if row.dwState != MIB_TCP_STATE_LISTEN as u32 {
                continue;
            }
            if out.len() >= cap {
                *truncated = true;
                return true;
            }
            out.push(ProcessSocket {
                pid: row.dwOwningPid,
                protocol: "tcp",
                ip_version: 4,
                local_ip: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port: ntohs_u32(row.dwLocalPort),
                remote_ip: None,
                remote_port: None,
                state: "LISTEN",
                state_id: 10,
                direction_id: 1,
            });
        }
        true
    }

    #[allow(unsafe_code)]
    fn collect_all_listen_tcp_v6(
        out: &mut Vec<ProcessSocket>,
        cap: usize,
        truncated: &mut bool,
    ) -> bool {
        let Ok((buf, used)) = fetch_tcp_table_aligned(AF_INET6 as u32) else {
            *truncated = true;
            return false;
        };
        if used < size_of::<u32>() || buf.is_empty() {
            return true;
        }
        let max_rows = used.saturating_sub(size_of::<u32>()) / size_of::<MIB_TCP6ROW_OWNER_PID>();
        let reported = buf[0] as usize;
        if reported > max_rows {
            *truncated = true;
        }
        let n = reported.min(max_rows);
        if n == 0 {
            return true;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_TCP6ROW_OWNER_PID>(), n)
        };
        for row in rows {
            if row.dwState != MIB_TCP_STATE_LISTEN as u32 {
                continue;
            }
            if out.len() >= cap {
                *truncated = true;
                return true;
            }
            out.push(ProcessSocket {
                pid: row.dwOwningPid,
                protocol: "tcp",
                ip_version: 6,
                local_ip: Ipv6Addr::from(row.ucLocalAddr).to_string(),
                local_port: ntohs_u32(row.dwLocalPort),
                remote_ip: None,
                remote_port: None,
                state: "LISTEN",
                state_id: 10,
                direction_id: 1,
            });
        }
        true
    }

    #[allow(unsafe_code)]
    fn collect_all_bound_udp_v4(
        out: &mut Vec<ProcessSocket>,
        cap: usize,
        truncated: &mut bool,
    ) -> bool {
        let Ok((buf, used)) = fetch_udp_table_aligned(AF_INET as u32) else {
            *truncated = true;
            return false;
        };
        if used < size_of::<u32>() || buf.is_empty() {
            return true;
        }
        let max_rows = used.saturating_sub(size_of::<u32>()) / size_of::<MIB_UDPROW_OWNER_PID>();
        let reported = buf[0] as usize;
        if reported > max_rows {
            *truncated = true;
        }
        let n = reported.min(max_rows);
        if n == 0 {
            return true;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_UDPROW_OWNER_PID>(), n)
        };
        for row in rows {
            if out.len() >= cap {
                *truncated = true;
                return true;
            }
            out.push(ProcessSocket {
                pid: row.dwOwningPid,
                protocol: "udp",
                ip_version: 4,
                local_ip: Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes()).to_string(),
                local_port: ntohs_u32(row.dwLocalPort),
                remote_ip: None,
                remote_port: None,
                state: "BOUND",
                state_id: 99,
                direction_id: 1,
            });
        }
        true
    }

    #[allow(unsafe_code)]
    fn collect_all_bound_udp_v6(
        out: &mut Vec<ProcessSocket>,
        cap: usize,
        truncated: &mut bool,
    ) -> bool {
        let Ok((buf, used)) = fetch_udp_table_aligned(AF_INET6 as u32) else {
            *truncated = true;
            return false;
        };
        if used < size_of::<u32>() || buf.is_empty() {
            return true;
        }
        let max_rows = used.saturating_sub(size_of::<u32>()) / size_of::<MIB_UDP6ROW_OWNER_PID>();
        let reported = buf[0] as usize;
        if reported > max_rows {
            *truncated = true;
        }
        let n = reported.min(max_rows);
        if n == 0 {
            return true;
        }
        let rows = unsafe {
            std::slice::from_raw_parts(buf.as_ptr().add(1).cast::<MIB_UDP6ROW_OWNER_PID>(), n)
        };
        for row in rows {
            if out.len() >= cap {
                *truncated = true;
                return true;
            }
            out.push(ProcessSocket {
                pid: row.dwOwningPid,
                protocol: "udp",
                ip_version: 6,
                local_ip: Ipv6Addr::from(row.ucLocalAddr).to_string(),
                local_port: ntohs_u32(row.dwLocalPort),
                remote_ip: None,
                remote_port: None,
                state: "BOUND",
                state_id: 99,
                direction_id: 1,
            });
        }
        true
    }

    pub(crate) fn list_all_listening_sockets(
        max_sockets: usize,
    ) -> Result<(Vec<ProcessSocket>, bool), &'static str> {
        if max_sockets == 0 {
            return Ok((Vec::new(), false));
        }
        let mut out = Vec::new();
        let mut truncated = false;
        let mut ok_tables = 0u8;
        if collect_all_listen_tcp_v4(&mut out, max_sockets, &mut truncated) {
            ok_tables += 1;
        }
        if collect_all_listen_tcp_v6(&mut out, max_sockets, &mut truncated) {
            ok_tables += 1;
        }
        if collect_all_bound_udp_v4(&mut out, max_sockets, &mut truncated) {
            ok_tables += 1;
        }
        if collect_all_bound_udp_v6(&mut out, max_sockets, &mut truncated) {
            ok_tables += 1;
        }
        if ok_tables == 0 {
            return Err("socket_table_unavailable");
        }
        Ok((out, truncated))
    }

    pub fn list_sockets_for_pids(
        pids: &[u32],
        max_sockets: usize,
    ) -> Result<(Vec<ProcessSocket>, bool), &'static str> {
        let pid_set: BTreeSet<u32> = pids.iter().copied().collect();
        if pid_set.is_empty() || max_sockets == 0 {
            return Ok((Vec::new(), false));
        }
        let mut out = Vec::new();
        let mut truncated = false;
        let mut ok_tables = 0u8;
        if collect_tcp_v4(&pid_set, &mut out, max_sockets, &mut truncated) {
            ok_tables += 1;
        }
        if collect_tcp_v6(&pid_set, &mut out, max_sockets, &mut truncated) {
            ok_tables += 1;
        }
        if collect_udp_v4(&pid_set, &mut out, max_sockets, &mut truncated) {
            ok_tables += 1;
        }
        if collect_udp_v6(&pid_set, &mut out, max_sockets, &mut truncated) {
            ok_tables += 1;
        }
        if ok_tables == 0 {
            return Err("socket_table_unavailable");
        }
        Ok((out, truncated))
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{ProcessSocket, TcpOwner};
    use std::net::IpAddr;

    pub fn lookup_tcp_owner(_target: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
        Err("windows_only_action")
    }

    pub fn list_sockets_for_pids(
        _pids: &[u32],
        _max_sockets: usize,
    ) -> Result<(Vec<ProcessSocket>, bool), &'static str> {
        Err("windows_only_action")
    }
}

#[cfg(windows)]
pub(crate) use imp::list_all_listening_sockets;
pub use imp::{list_sockets_for_pids, lookup_tcp_owner};
