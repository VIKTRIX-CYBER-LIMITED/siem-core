#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpOwner {
    pub pid: u32,
    pub image_path: String,
}

#[cfg(windows)]
mod imp {
    use super::TcpOwner;
    use crate::process::query_process_image;
    use std::mem::{align_of, offset_of, size_of};
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, FALSE};
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
        MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_TCP_STATE_ESTAB,
        MIB_TCP_STATE_LISTEN, TCP_TABLE_OWNER_PID_ALL,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    const MAX_TCP_TABLE_BYTES: usize = 16 * 1024 * 1024;

    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCPTABLE_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCPROW_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCP6TABLE_OWNER_PID>());
    const _: () = assert!(align_of::<u32>() >= align_of::<MIB_TCP6ROW_OWNER_PID>());
    const _: () = assert!(offset_of!(MIB_TCPTABLE_OWNER_PID, table) == size_of::<u32>());
    const _: () = assert!(offset_of!(MIB_TCP6TABLE_OWNER_PID, table) == size_of::<u32>());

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
                if size == 0 || (size as usize) > MAX_TCP_TABLE_BYTES {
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
}

#[cfg(not(windows))]
mod imp {
    use super::TcpOwner;
    use std::net::IpAddr;

    pub fn lookup_tcp_owner(_target: IpAddr) -> Result<Option<TcpOwner>, &'static str> {
        Err("windows_only_action")
    }
}

pub use imp::lookup_tcp_owner;
