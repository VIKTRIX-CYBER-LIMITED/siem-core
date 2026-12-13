use std::collections::{BTreeMap, BTreeSet, VecDeque};

pub const MAX_ANCESTRY_HOPS: usize = 16;

/// Protected OS security/kernel process basenames refused before any `PROCESS_VM_READ` open.
const PROTECTED_PROCESS_BASENAMES: &[&str] = &[
    "lsass.exe",
    "csrss.exe",
    "smss.exe",
    "wininit.exe",
    "lsaiso.exe",
    "system",
    "secure system",
    "registry",
    "memory compression",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadedModule {
    pub path: String,
    pub base_address: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessModulesSnapshot {
    pub pid: u32,
    pub create_time_100ns: u64,
    pub image_path: String,
    pub modules: Vec<LoadedModule>,
    pub total_observed: u32,
    pub truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessSnapshotEntry {
    pub pid: u32,
    pub ppid: u32,
    pub exe_name: String,
    pub image_path: String,
    pub create_time_100ns: Option<u64>,
    pub cmd_line: String,
    pub user_sid: String,
    pub integrity: String,
    pub integrity_id: Option<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessTreeNode {
    pub entry: ProcessSnapshotEntry,
    pub depth: i8,
    pub relation: &'static str,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessTreeSnapshot {
    pub nodes: Vec<ProcessTreeNode>,
    pub truncated: bool,
}

/// True when a process path or basename names a protected Windows security/kernel process
/// (`lsass.exe`, `csrss.exe`, `smss.exe`, `wininit.exe`, `lsaiso.exe`, etc.).
pub fn is_protected_process_name(name_or_path: &str) -> bool {
    let trimmed = name_or_path.trim().trim_matches('"');
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    PROTECTED_PROCESS_BASENAMES.contains(&base.as_str())
}

/// Map a Windows Mandatory Integrity RID to `(OCSF integrity label, OCSF integrity_id)`.
pub fn map_integrity_rid(rid: u32) -> (&'static str, u8) {
    if rid < 0x1000 {
        ("Untrusted", 1)
    } else if rid < 0x2000 {
        ("Low", 2)
    } else if rid < 0x3000 {
        ("Medium", 3)
    } else if rid < 0x4000 {
        ("High", 4)
    } else if rid < 0x5000 {
        ("System", 5)
    } else {
        ("Protected", 6)
    }
}

/// Pure, cycle-safe, PID-reuse-fenced ancestry + bounded descendant resolver.
pub fn resolve_process_tree(
    entries: &[ProcessSnapshotEntry],
    target_pid: u32,
    max_depth: u8,
    max_procs: usize,
) -> Result<ProcessTreeSnapshot, &'static str> {
    let mut by_pid: BTreeMap<u32, &ProcessSnapshotEntry> = BTreeMap::new();
    let mut children_map: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
    for entry in entries {
        by_pid.entry(entry.pid).or_insert(entry);
    }
    for entry in by_pid.values() {
        if entry.ppid != 0 && entry.ppid != entry.pid {
            children_map.entry(entry.ppid).or_default().push(entry.pid);
        }
    }
    for kids in children_map.values_mut() {
        kids.sort_unstable();
        kids.dedup();
    }

    let target = *by_pid.get(&target_pid).ok_or("pid_not_found")?;

    // 1. Walk ancestors upward (cycle-safe + create_time PID-reuse fenced).
    let mut ancestors_rev: Vec<ProcessTreeNode> = Vec::new();
    let mut visited: BTreeSet<u32> = BTreeSet::new();
    visited.insert(target.pid);
    let mut cur = target;
    for hop in 1..=MAX_ANCESTRY_HOPS {
        let ppid = cur.ppid;
        if ppid == 0 || ppid == cur.pid || visited.contains(&ppid) {
            break;
        }
        let Some(&parent) = by_pid.get(&ppid) else {
            break;
        };
        if let (Some(p_ct), Some(c_ct)) = (parent.create_time_100ns, cur.create_time_100ns) {
            if p_ct > c_ct {
                break;
            }
        }
        visited.insert(parent.pid);
        ancestors_rev.push(ProcessTreeNode {
            entry: parent.clone(),
            depth: -(hop as i8),
            relation: "ancestor",
        });
        cur = parent;
    }
    let mut ancestry_truncated = false;
    if ancestors_rev.len() == MAX_ANCESTRY_HOPS {
        let ppid = cur.ppid;
        if ppid != 0 && ppid != cur.pid && !visited.contains(&ppid) {
            if let Some(&parent) = by_pid.get(&ppid) {
                let reuse_ok = match (parent.create_time_100ns, cur.create_time_100ns) {
                    (Some(p_ct), Some(c_ct)) => p_ct <= c_ct,
                    _ => true,
                };
                if reuse_ok {
                    ancestry_truncated = true;
                }
            }
        }
    }
    ancestors_rev.reverse();

    let cap = max_procs.max(1);
    let mut out: Vec<ProcessTreeNode> = Vec::with_capacity(cap);
    let mut truncated = ancestry_truncated;

    // Always include target first in budget accounting, then ancestors (nearest first if tight).
    if ancestors_rev.len() + 1 > cap {
        truncated = true;
        let keep = cap - 1;
        let skip = ancestors_rev.len() - keep;
        out.extend(ancestors_rev.into_iter().skip(skip));
    } else {
        out.extend(ancestors_rev);
    }
    out.push(ProcessTreeNode {
        entry: target.clone(),
        depth: 0,
        relation: "target",
    });

    // 2. BFS descendants up to max_depth (1..=4), fenced on create_time and max_procs cap.
    let mut queue: VecDeque<(u32, u8, Option<u64>)> = VecDeque::new();
    queue.push_back((target.pid, 0, target.create_time_100ns));
    while let Some((cur_pid, depth, parent_ct)) = queue.pop_front() {
        if depth >= max_depth {
            continue;
        }
        let Some(kids) = children_map.get(&cur_pid) else {
            continue;
        };
        for &kid_pid in kids {
            if visited.contains(&kid_pid) {
                continue;
            }
            let Some(&kid) = by_pid.get(&kid_pid) else {
                continue;
            };
            if let (Some(p_ct), Some(k_ct)) = (parent_ct, kid.create_time_100ns) {
                if k_ct < p_ct {
                    continue;
                }
            }
            visited.insert(kid_pid);
            if out.len() >= cap {
                truncated = true;
                return Ok(ProcessTreeSnapshot {
                    nodes: out,
                    truncated,
                });
            }
            let next_depth = depth + 1;
            out.push(ProcessTreeNode {
                entry: kid.clone(),
                depth: next_depth as i8,
                relation: "descendant",
            });
            queue.push_back((kid_pid, next_depth, kid.create_time_100ns));
        }
    }

    Ok(ProcessTreeSnapshot {
        nodes: out,
        truncated,
    })
}

#[cfg(windows)]
mod imp {
    use super::{
        is_protected_process_name, map_integrity_rid, resolve_process_tree, LoadedModule,
        ProcessModulesSnapshot, ProcessSnapshotEntry, ProcessTreeSnapshot, MAX_ANCESTRY_HOPS,
    };
    use crate::file_walk::normalize_final_dos_path;
    use crate::util::OwnedWinHandle;
    use std::collections::{BTreeMap, BTreeSet, VecDeque};
    use std::mem::{size_of, zeroed};
    use std::ptr::null_mut;
    use windows_sys::Wdk::System::Threading::{
        NtQueryInformationProcess, ProcessCommandLineInformation, ProcessProtectionInformation,
    };
    use windows_sys::Win32::Foundation::{
        GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_INVALID_PARAMETER, FALSE, FILETIME,
        HANDLE, HLOCAL, HMODULE, INVALID_HANDLE_VALUE, MAX_PATH, UNICODE_STRING,
    };
    use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
    use windows_sys::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
        TokenUser, TOKEN_MANDATORY_LABEL, TOKEN_QUERY, TOKEN_USER,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        EnumProcessModulesEx, GetModuleFileNameExW, LIST_MODULES_ALL,
    };
    use windows_sys::Win32::System::Threading::{
        GetProcessTimes, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW,
        PROCESS_QUERY_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ,
    };

    const MAX_ENUM_MODULES: usize = 512;
    const MAX_SNAPSHOT_PROCS: usize = 4_096;
    const MAX_ENRICH_CANDIDATES: usize = 128;
    // Full Win32 CreateProcessW 32,767 UTF-16 char limit (65,534 B) + UNICODE_STRING header.
    const MAX_CMDLINE_BUF_BYTES: usize = 65_536 + 256;
    const MAX_TOKEN_BUF_BYTES: usize = 4_096;

    pub(crate) struct ProcessDetailOutcome {
        pub(crate) image_path: String,
        pub(crate) cmd_line: String,
        pub(crate) cmdline_capped: bool,
        pub(crate) unreadable: bool,
    }

    fn filetime_to_u64(ft: FILETIME) -> u64 {
        ((ft.dwHighDateTime as u64) << 32) | (ft.dwLowDateTime as u64)
    }

    fn utf16_nul_to_string(slice: &[u16]) -> String {
        let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
        String::from_utf16_lossy(&slice[..len])
    }

    #[allow(unsafe_code)]
    fn query_image_from_handle(proc_hdl: HANDLE) -> Option<String> {
        unsafe {
            let mut len: u32 = MAX_PATH * 4;
            let mut buf = vec![0u16; len as usize];
            if QueryFullProcessImageNameW(proc_hdl, 0, buf.as_mut_ptr(), &mut len) == 0 || len == 0
            {
                return None;
            }
            String::from_utf16(&buf[..len as usize]).ok()
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn query_process_image(pid: u32) -> Option<String> {
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if h.is_null() {
                return None;
            }
            let owned = OwnedWinHandle(h);
            query_image_from_handle(owned.0)
        }
    }

    #[allow(unsafe_code)]
    fn query_create_time_from_handle(proc_hdl: HANDLE) -> Option<u64> {
        unsafe {
            let mut creation: FILETIME = zeroed();
            let mut exit: FILETIME = zeroed();
            let mut kernel: FILETIME = zeroed();
            let mut user: FILETIME = zeroed();
            if GetProcessTimes(proc_hdl, &mut creation, &mut exit, &mut kernel, &mut user) == 0 {
                return None;
            }
            Some(filetime_to_u64(creation))
        }
    }

    #[allow(unsafe_code)]
    fn is_process_protected_ppl(proc_hdl: HANDLE) -> bool {
        unsafe {
            let mut ps_protection: u8 = 0;
            let mut ret_len: u32 = 0;
            let status = NtQueryInformationProcess(
                proc_hdl,
                ProcessProtectionInformation,
                (&raw mut ps_protection).cast(),
                size_of::<u8>() as u32,
                &mut ret_len,
            );
            status >= 0 && (ps_protection & 0x07) != 0
        }
    }

    /// Returns `(cmd_line, cmdline_capped, read_failed)` so oversized or unreadable
    /// command lines NEVER silently masquerade as empty (RR2-1 Windows parity).
    #[allow(unsafe_code)]
    fn query_cmdline_from_handle(proc_hdl: HANDLE) -> (String, bool, bool) {
        unsafe {
            let mut needed: u32 = 0;
            let _ = NtQueryInformationProcess(
                proc_hdl,
                ProcessCommandLineInformation,
                null_mut(),
                0,
                &mut needed,
            );
            if needed as usize > MAX_CMDLINE_BUF_BYTES {
                return (String::new(), true, false);
            }
            let alloc_bytes =
                (needed as usize).clamp(size_of::<UNICODE_STRING>(), MAX_CMDLINE_BUF_BYTES);
            let words = alloc_bytes.div_ceil(size_of::<usize>());
            let mut buf = vec![0usize; words];
            let mut ret_len: u32 = 0;
            let status = NtQueryInformationProcess(
                proc_hdl,
                ProcessCommandLineInformation,
                buf.as_mut_ptr().cast(),
                (words * size_of::<usize>()) as u32,
                &mut ret_len,
            );
            if status < 0 || (ret_len as usize) < size_of::<UNICODE_STRING>() {
                return (String::new(), false, true);
            }
            let us = &*(buf.as_ptr().cast::<UNICODE_STRING>());
            if us.Buffer.is_null() || us.Length == 0 {
                return (String::new(), false, false);
            }
            let byte_start = (us.Buffer as usize).saturating_sub(buf.as_ptr() as usize);
            let byte_len = us.Length as usize;
            let total_bytes = words * size_of::<usize>();
            if byte_start + byte_len > total_bytes || !byte_len.is_multiple_of(2) {
                return (String::new(), false, true);
            }
            let chars = std::slice::from_raw_parts(us.Buffer, byte_len / 2);
            (String::from_utf16_lossy(chars), false, false)
        }
    }

    #[allow(unsafe_code)]
    fn query_token_sid_and_integrity(proc_hdl: HANDLE) -> (String, String, Option<u8>) {
        unsafe {
            let mut raw_tok: HANDLE = null_mut();
            if OpenProcessToken(proc_hdl, TOKEN_QUERY, &mut raw_tok) == 0 || raw_tok.is_null() {
                return (String::new(), String::new(), None);
            }
            let tok = OwnedWinHandle(raw_tok);

            let mut user_sid = String::new();
            let mut ubuf = vec![0usize; MAX_TOKEN_BUF_BYTES / size_of::<usize>()];
            let mut ulen: u32 = 0;
            if GetTokenInformation(
                tok.0,
                TokenUser,
                ubuf.as_mut_ptr().cast(),
                MAX_TOKEN_BUF_BYTES as u32,
                &mut ulen,
            ) != 0
                && (ulen as usize) >= size_of::<TOKEN_USER>()
            {
                let tu = &*(ubuf.as_ptr().cast::<TOKEN_USER>());
                if !tu.User.Sid.is_null() {
                    let mut wide_sid: *mut u16 = null_mut();
                    if ConvertSidToStringSidW(tu.User.Sid, &mut wide_sid) != 0 && !wide_sid.is_null()
                    {
                        let mut n = 0usize;
                        while n < 256 && *wide_sid.add(n) != 0 {
                            n += 1;
                        }
                        user_sid = String::from_utf16_lossy(std::slice::from_raw_parts(wide_sid, n));
                        let _ = LocalFree(wide_sid as HLOCAL);
                    }
                }
            }

            let mut integrity = String::new();
            let mut integrity_id = None;
            let mut ibuf = vec![0usize; MAX_TOKEN_BUF_BYTES / size_of::<usize>()];
            let mut ilen: u32 = 0;
            if GetTokenInformation(
                tok.0,
                TokenIntegrityLevel,
                ibuf.as_mut_ptr().cast(),
                MAX_TOKEN_BUF_BYTES as u32,
                &mut ilen,
            ) != 0
                && (ilen as usize) >= size_of::<TOKEN_MANDATORY_LABEL>()
            {
                let tml = &*(ibuf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>());
                let sid = tml.Label.Sid;
                if !sid.is_null() {
                    let count_ptr = GetSidSubAuthorityCount(sid);
                    if !count_ptr.is_null() && *count_ptr > 0 {
                        let sub_idx = (*count_ptr - 1) as u32;
                        let rid_ptr = GetSidSubAuthority(sid, sub_idx);
                        if !rid_ptr.is_null() {
                            let (lbl, id) = map_integrity_rid(*rid_ptr);
                            integrity = lbl.to_string();
                            integrity_id = Some(id);
                        }
                    }
                }
            }

            (user_sid, integrity, integrity_id)
        }
    }

    #[allow(unsafe_code)]
    pub fn enumerate_process_modules(
        pid: u32,
        expected_create_time_100ns: u64,
    ) -> Result<ProcessModulesSnapshot, &'static str> {
        if pid == 0 || pid == 4 {
            return Err("protected_target");
        }
        // Step 1: Open with PROCESS_QUERY_LIMITED_INFORMATION ONLY so protected targets
        // (lsass/csrss/PPL) are refused BEFORE any PROCESS_VM_READ handle is requested.
        let limited = unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
            if h.is_null() {
                return match GetLastError() {
                    ERROR_INVALID_PARAMETER => Err("pid_reused_or_exited"),
                    ERROR_ACCESS_DENIED => Err("protected_target"),
                    _ => Err("process_open_failed"),
                };
            }
            OwnedWinHandle(h)
        };

        let image_path = query_image_from_handle(limited.0).unwrap_or_default();
        if is_protected_process_name(&image_path) || is_process_protected_ppl(limited.0) {
            return Err("protected_target");
        }
        let actual_ct = query_create_time_from_handle(limited.0).ok_or("pid_reused_or_exited")?;
        if actual_ct != expected_create_time_100ns {
            return Err("pid_reused_or_exited");
        }
        drop(limited);

        // Step 2: Open VM_READ handle strictly after non-protected + create_time fence passes,
        // and immediately re-verify create_time on the VM handle to close any TOCTOU window.
        let vm = unsafe {
            let h = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
            if h.is_null() {
                return match GetLastError() {
                    ERROR_INVALID_PARAMETER => Err("pid_reused_or_exited"),
                    ERROR_ACCESS_DENIED => Err("protected_target"),
                    _ => Err("process_open_failed"),
                };
            }
            OwnedWinHandle(h)
        };
        let vm_ct = query_create_time_from_handle(vm.0).ok_or("pid_reused_or_exited")?;
        if vm_ct != expected_create_time_100ns {
            return Err("pid_reused_or_exited");
        }

        // Step 3: Enumerate loaded modules (both 64-bit and WOW64 32-bit via LIST_MODULES_ALL).
        let mut hmods: Vec<HMODULE> = vec![null_mut(); MAX_ENUM_MODULES];
        let mut needed: u32 = 0;
        let ok = unsafe {
            EnumProcessModulesEx(
                vm.0,
                hmods.as_mut_ptr(),
                (hmods.len() * size_of::<HMODULE>()) as u32,
                &mut needed,
                LIST_MODULES_ALL,
            )
        };
        if ok == 0 {
            return match unsafe { GetLastError() } {
                ERROR_ACCESS_DENIED => Err("protected_target"),
                _ => Err("module_enum_failed"),
            };
        }
        let total_slots = (needed as usize) / size_of::<HMODULE>();
        let count = total_slots.min(hmods.len());

        let mut seen: BTreeSet<String> = BTreeSet::new();
        let mut modules = Vec::with_capacity(count);
        let mut path_buf = vec![0u16; (MAX_PATH * 4) as usize];
        let mut truncated = total_slots > hmods.len();
        for &hmod in &hmods[..count] {
            if hmod.is_null() {
                continue;
            }
            let len = unsafe {
                GetModuleFileNameExW(vm.0, hmod, path_buf.as_mut_ptr(), path_buf.len() as u32)
            } as usize;
            if len == 0 || len >= path_buf.len() {
                truncated = true;
                continue;
            }
            let raw = String::from_utf16_lossy(&path_buf[..len]);
            let clean = normalize_final_dos_path(&raw).unwrap_or(raw);
            let key = clean.to_ascii_lowercase();
            if seen.insert(key) {
                modules.push(LoadedModule {
                    path: clean,
                    base_address: hmod as usize as u64,
                });
            }
        }

        Ok(ProcessModulesSnapshot {
            pid,
            create_time_100ns: vm_ct,
            image_path,
            modules,
            total_observed: total_slots as u32,
            truncated,
        })
    }

    pub(crate) type ToolhelpEntry = (u32, u32, String);

    #[allow(unsafe_code)]
    pub(crate) fn collect_toolhelp_entries() -> Result<(Vec<ToolhelpEntry>, bool), &'static str> {
        unsafe {
            let snap_raw = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
            if snap_raw.is_null() || snap_raw == INVALID_HANDLE_VALUE {
                return Err("process_snapshot_failed");
            }
            let snap = OwnedWinHandle(snap_raw);
            let mut pe: PROCESSENTRY32W = zeroed();
            pe.dwSize = size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap.0, &mut pe) == 0 {
                return Err("process_snapshot_failed");
            }
            let mut rows = Vec::new();
            let mut truncated = false;
            loop {
                rows.push((
                    pe.th32ProcessID,
                    pe.th32ParentProcessID,
                    utf16_nul_to_string(&pe.szExeFile),
                ));
                if rows.len() >= MAX_SNAPSHOT_PROCS {
                    if Process32NextW(snap.0, &mut pe) != 0 {
                        truncated = true;
                    }
                    break;
                }
                if Process32NextW(snap.0, &mut pe) == 0 {
                    break;
                }
            }
            Ok((rows, truncated))
        }
    }

    #[allow(unsafe_code)]
    pub(crate) fn query_image_and_cmdline_safe(pid: u32, exe_name: &str) -> ProcessDetailOutcome {
        if pid == 0 || pid == 4 || is_protected_process_name(exe_name) {
            return ProcessDetailOutcome {
                image_path: String::new(),
                cmd_line: String::new(),
                cmdline_capped: false,
                unreadable: false,
            };
        }
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if h.is_null() {
            let err = unsafe { GetLastError() };
            return ProcessDetailOutcome {
                image_path: String::new(),
                cmd_line: String::new(),
                cmdline_capped: false,
                unreadable: err != ERROR_INVALID_PARAMETER,
            };
        }
        let owned = OwnedWinHandle(h);
        let (image_path, img_failed) = match query_image_from_handle(owned.0) {
            Some(p) => (p, false),
            None => (String::new(), true),
        };
        let (cmd_line, cmdline_capped, cmd_failed) = query_cmdline_from_handle(owned.0);
        ProcessDetailOutcome {
            image_path,
            cmd_line,
            cmdline_capped,
            unreadable: img_failed || cmd_failed,
        }
    }

    #[allow(unsafe_code)]
    fn enrich_process_entry(
        pid: u32,
        ppid: u32,
        exe_name: String,
    ) -> (ProcessSnapshotEntry, bool) {
        let mut entry = ProcessSnapshotEntry {
            pid,
            ppid,
            exe_name: exe_name.clone(),
            image_path: String::new(),
            create_time_100ns: None,
            cmd_line: String::new(),
            user_sid: String::new(),
            integrity: String::new(),
            integrity_id: None,
        };
        // Never open a handle to protected kernel/credential processes even with limited access.
        if pid == 0 || pid == 4 || is_protected_process_name(&exe_name) {
            return (entry, false);
        }
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid) };
        if h.is_null() {
            let err = unsafe { GetLastError() };
            return (entry, err != ERROR_INVALID_PARAMETER);
        }
        let owned = OwnedWinHandle(h);
        let mut incomplete = false;
        if let Some(img) = query_image_from_handle(owned.0) {
            entry.image_path = img;
        } else {
            incomplete = true;
        }
        entry.create_time_100ns = query_create_time_from_handle(owned.0);
        let (cmd, capped, failed) = query_cmdline_from_handle(owned.0);
        if capped || failed {
            incomplete = true;
        }
        entry.cmd_line = cmd;
        let (sid, integ, integ_id) = query_token_sid_and_integrity(owned.0);
        entry.user_sid = sid;
        entry.integrity = integ;
        entry.integrity_id = integ_id;
        (entry, incomplete)
    }

    pub fn snapshot_process_tree(
        target_pid: u32,
        max_depth: u8,
        max_procs: usize,
    ) -> Result<ProcessTreeSnapshot, &'static str> {
        let (raw_rows, mut snap_truncated) = collect_toolhelp_entries()?;
        let mut by_pid: BTreeMap<u32, (u32, String)> = BTreeMap::new();
        let mut kids_map: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for (pid, ppid, exe) in raw_rows {
            by_pid.entry(pid).or_insert((ppid, exe));
        }
        if !by_pid.contains_key(&target_pid) {
            return Err("pid_not_found");
        }
        for (&pid, (ppid, _)) in &by_pid {
            if *ppid != 0 && *ppid != pid {
                kids_map.entry(*ppid).or_default().push(pid);
            }
        }

        // Narrow to candidate ancestors + bounded BFS descendants BEFORE calling OpenProcess,
        // so unrelated system processes are never opened.
        let mut candidates: BTreeSet<u32> = BTreeSet::new();
        candidates.insert(target_pid);
        let mut cur = target_pid;
        for _ in 0..MAX_ANCESTRY_HOPS {
            let Some(&(ppid, _)) = by_pid.get(&cur) else {
                break;
            };
            if ppid == 0 || ppid == cur || !candidates.insert(ppid) {
                break;
            }
            cur = ppid;
        }
        let mut queue: VecDeque<(u32, u8)> = VecDeque::new();
        queue.push_back((target_pid, 0));
        while let Some((p, d)) = queue.pop_front() {
            if d >= max_depth {
                continue;
            }
            if let Some(kids) = kids_map.get(&p) {
                for &k in kids {
                    if candidates.contains(&k) {
                        continue;
                    }
                    if candidates.len() >= MAX_ENRICH_CANDIDATES {
                        snap_truncated = true;
                        break;
                    }
                    if candidates.insert(k) {
                        queue.push_back((k, d + 1));
                    }
                }
            }
        }

        let mut enriched: Vec<ProcessSnapshotEntry> = Vec::with_capacity(candidates.len());
        for pid in candidates {
            let Some((ppid, exe)) = by_pid.get(&pid) else {
                continue;
            };
            let (entry, incomplete) = enrich_process_entry(pid, *ppid, exe.clone());
            if incomplete {
                snap_truncated = true;
            }
            enriched.push(entry);
        }

        let mut tree = resolve_process_tree(&enriched, target_pid, max_depth, max_procs)?;
        tree.truncated |= snap_truncated;
        Ok(tree)
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{ProcessModulesSnapshot, ProcessTreeSnapshot};

    pub fn enumerate_process_modules(
        pid: u32,
        _expected_create_time_100ns: u64,
    ) -> Result<ProcessModulesSnapshot, &'static str> {
        if pid == 0 || pid == 4 {
            return Err("protected_target");
        }
        Err("windows_only_action")
    }

    pub fn snapshot_process_tree(
        _target_pid: u32,
        _max_depth: u8,
        _max_procs: usize,
    ) -> Result<ProcessTreeSnapshot, &'static str> {
        Err("windows_only_action")
    }
}

#[cfg(windows)]
pub(crate) use imp::{
    collect_toolhelp_entries, query_image_and_cmdline_safe, query_process_image,
};
pub use imp::{enumerate_process_modules, snapshot_process_tree};
