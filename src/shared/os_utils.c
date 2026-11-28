/*
 * Shared functions for Rootcheck events decoding
 * Copyright (C) 2015, Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include "shared.h"
#include "os_utils.h"

#ifdef WIN32
#include <tlhelp32.h>
#include <windows.h>
#include <wchar.h>
#include <limits.h>
#endif

#ifndef WIN32

char *w_os_get_runps(const char *ps, int mpid)
{
    char *tmp_str, *nbuf;
    char buf[OS_SIZE_2048 + 1];
    char command[OS_SIZE_1024 + 1];
    FILE *fp;

    buf[0] = '\0';
    command[0] = '\0';
    command[OS_SIZE_1024] = '\0';

    snprintf(command, OS_SIZE_1024, "%s -p %d 2> /dev/null", ps, mpid);
    fp = popen(command, "r");
    if (fp) {
        while (fgets(buf, OS_SIZE_2048, fp) != NULL) {
            tmp_str = strchr(buf, ':');
            if (!tmp_str) {
                continue;
            }

            nbuf = tmp_str++;

            tmp_str = strchr(nbuf, ' ');
            if (!tmp_str) {
                continue;
            }
            tmp_str++;

            /* Remove whitespaces */
            while (*tmp_str == ' ') {
                tmp_str++;
            }

            nbuf = tmp_str;

            tmp_str = strchr(nbuf, '\n');
            if (tmp_str) {
                *tmp_str = '\0';
            }

            pclose(fp);
            return (strdup(nbuf));
        }

        pclose(fp);
    }

    return (NULL);
}

/* Get list of Unix processes */
OSList *w_os_get_process_list()
{
    int i = 1;
    pid_t max_pid = MAX_PID;
    OSList *p_list = NULL;
    char ps[OS_SIZE_1024 + 1];

    /* Check where ps is */
    memset(ps, '\0', OS_SIZE_1024 + 1);
    strncpy(ps, "/bin/ps", OS_SIZE_1024);
    if (!w_is_file(ps)) {
        strncpy(ps, "/usr/bin/ps", OS_SIZE_1024);
        if (!w_is_file(ps)) {
            mterror(ARGV0, "'ps' not found.");
            return (NULL);
        }
    }

    /* Create process list */
    p_list = OSList_Create();
    if (!p_list) {
        mterror(ARGV0, LIST_ERROR);
        return (NULL);
    }

    for (i = 1; i <= max_pid; i++) {
        /* Check if the pid is present */
        if ((!((getsid(i) == -1) && (errno == ESRCH))) &&
                (!((getpgid(i) == -1) && (errno == ESRCH)))) {
            W_Proc_Info *p_info;
            char *p_name;

            p_name = w_os_get_runps(ps, (int)i);
            if (!p_name) {
                continue;
            }

            os_calloc(1, sizeof(W_Proc_Info), p_info);
            p_info->p_path = p_name;
            p_info->p_name = NULL;
            OSList_AddData(p_list, p_info);
        }
    }

    return (p_list);
}

#endif
/* Check if a file exists */
int w_is_file(const char * const file) {
    FILE *fp = wfopen(file, "r");
    int is_exist = 0;
    if (fp != NULL) {
        is_exist = 1;
        fclose(fp);
    }
    return is_exist;
}

/* Delete the process list */
int w_del_plist(OSList *p_list)
{
    OSListNode *l_node;
    OSListNode *p_node = NULL;

    if (p_list == NULL) {
        return (0);
    }

    l_node = OSList_GetFirstNode(p_list);
    while (l_node) {
        W_Proc_Info *pinfo;

        pinfo = (W_Proc_Info *)l_node->data;

        if (pinfo->p_name) {
            free(pinfo->p_name);
        }

        if (pinfo->p_path) {
            free(pinfo->p_path);
        }

        free(l_node->data);

        if (p_node) {
            free(p_node);
            p_node = NULL;
        }
        p_node = l_node;

        l_node = OSList_GetNextNode(p_list);
    }

    if (p_node) {
        free(p_node);
        p_node = NULL;
    }

    pthread_mutex_destroy(&(p_list->mutex));
    pthread_rwlock_destroy(&(p_list->wr_mutex));

    free(p_list);

    return (1);
}

#ifdef WIN32

#ifndef PROCESS_QUERY_LIMITED_INFORMATION
#define PROCESS_QUERY_LIMITED_INFORMATION 0x1000
#endif

typedef LONG vindex_ntstatus_t;

typedef struct _vindex_unicode_string {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} vindex_unicode_string_t;

typedef struct _vindex_system_process_id_info {
    PVOID ProcessId;
    vindex_unicode_string_t ImageName;
} vindex_system_process_id_info_t;

typedef vindex_ntstatus_t (WINAPI *pfn_nt_query_system_information_t)(
    ULONG SystemInformationClass,
    PVOID SystemInformation,
    ULONG SystemInformationLength,
    PULONG ReturnLength
);

typedef BOOL (WINAPI *pfn_query_full_process_image_name_w_t)(
    HANDLE hProcess,
    DWORD dwFlags,
    LPWSTR lpExeName,
    PDWORD lpdwSize
);

#define VINDEX_SYS_PROCESS_ID_INFORMATION  0x58UL
#define VINDEX_STATUS_INFO_LENGTH_MISMATCH ((vindex_ntstatus_t)0xC0000004L)
#define VINDEX_STATUS_INVALID_CID          ((vindex_ntstatus_t)0xC000000BL)
#define VINDEX_NT_SUCCESS(st)              ((st) >= 0)

static int vindex_wcs_prefix_ieq(const WCHAR *a, const WCHAR *b, size_t n)
{
    size_t i;

    for (i = 0; i < n; i++) {
        WCHAR ca = a[i];
        WCHAR cb = b[i];

        if (ca >= L'A' && ca <= L'Z') {
            ca = (WCHAR)(ca + (L'a' - L'A'));
        }
        if (cb >= L'A' && cb <= L'Z') {
            cb = (WCHAR)(cb + (L'a' - L'A'));
        }
        if (ca != cb) {
            return 0;
        }
    }

    return 1;
}

static int vindex_wide_to_utf8_buf(const WCHAR *src, char *out, size_t out_len)
{
    int written;

    if (!src || !src[0] || !out || out_len < 2 || out_len > (size_t)INT_MAX) {
        return 0;
    }

    written = WideCharToMultiByte(CP_UTF8, 0, src, -1, out, (int)out_len, NULL, NULL);
    if (written <= 0) {
        written = WideCharToMultiByte(CP_ACP, 0, src, -1, out, (int)out_len, NULL, NULL);
    }
    if (written <= 0) {
        out[0] = '\0';
        return 0;
    }

    out[out_len - 1] = '\0';
    return 1;
}

static int vindex_nt_path_to_win32_utf8(const WCHAR *nt_path, size_t nt_wchars, char *out, size_t out_len)
{
    WCHAR drives[512];
    DWORD dlen;
    WCHAR best_drive[3] = { 0, 0, 0 };
    size_t best_tlen = 0;

    dlen = GetLogicalDriveStringsW((DWORD)(sizeof(drives) / sizeof(drives[0])) - 1, drives);
    if (dlen > 0 && dlen < sizeof(drives) / sizeof(drives[0])) {
        const WCHAR *p = drives;

        while (*p) {
            size_t entry_len = wcslen(p);

            if (entry_len >= 2 && p[1] == L':') {
                WCHAR drv[3] = { p[0], p[1], L'\0' };
                WCHAR target[1024];
                DWORD qlen = QueryDosDeviceW(drv, target, (DWORD)(sizeof(target) / sizeof(target[0])));

                if (qlen > 0) {
                    size_t tlen;

                    target[(sizeof(target) / sizeof(target[0])) - 1] = L'\0';
                    tlen = wcslen(target);
                    while (tlen > 0 && target[tlen - 1] == L'\\') {
                        tlen--;
                    }

                    if (tlen > best_tlen &&
                        nt_wchars >= tlen &&
                        (nt_wchars == tlen || nt_path[tlen] == L'\\') &&
                        vindex_wcs_prefix_ieq(nt_path, target, tlen)) {
                        best_tlen = tlen;
                        best_drive[0] = drv[0];
                        best_drive[1] = drv[1];
                        best_drive[2] = L'\0';
                    }
                }
            }

            p += entry_len + 1;
        }
    }

    if (best_tlen > 0) {
        size_t suffix_len = nt_wchars - best_tlen;
        WCHAR *wout = NULL;
        int ok;

        os_calloc(2 + suffix_len + 1, sizeof(WCHAR), wout);
        wout[0] = best_drive[0];
        wout[1] = best_drive[1];
        if (suffix_len > 0) {
            memcpy(wout + 2, nt_path + best_tlen, suffix_len * sizeof(WCHAR));
        }
        wout[2 + suffix_len] = L'\0';

        ok = vindex_wide_to_utf8_buf(wout, out, out_len);
        os_free(wout);
        return ok;
    }

    if (nt_wchars > 12 && vindex_wcs_prefix_ieq(nt_path, L"\\Device\\Mup\\", 12)) {
        size_t suffix_len = nt_wchars - 12;
        WCHAR *wout = NULL;
        int ok;

        os_calloc(2 + suffix_len + 1, sizeof(WCHAR), wout);
        wout[0] = L'\\';
        wout[1] = L'\\';
        memcpy(wout + 2, nt_path + 12, suffix_len * sizeof(WCHAR));
        wout[2 + suffix_len] = L'\0';

        ok = vindex_wide_to_utf8_buf(wout, out, out_len);
        os_free(wout);
        return ok;
    }

    return vindex_wide_to_utf8_buf(nt_path, out, out_len);
}

static volatile LONG vindex_nt_fallback_logged = 0;

static int vindex_query_path_nt(DWORD pid, char *out, size_t out_len, int *handled, vindex_ntstatus_t *last_status)
{
    HMODULE hNtdll;
    FARPROC proc;
    pfn_nt_query_system_information_t pfnNtQuery = NULL;
    vindex_system_process_id_info_t info;
    vindex_ntstatus_t status = (vindex_ntstatus_t)0xC0000001L;
    USHORT buf_bytes = 1024;
    WCHAR *wbuf = NULL;
    int attempt;

    *handled = 0;
    if (last_status) {
        *last_status = status;
    }

    hNtdll = GetModuleHandleA("ntdll.dll");
    if (!hNtdll) {
        return 0;
    }

    proc = GetProcAddress(hNtdll, "NtQuerySystemInformation");
    if (!proc) {
        return 0;
    }
    memcpy(&pfnNtQuery, &proc, sizeof(pfnNtQuery));

    for (attempt = 0; attempt < 3; attempt++) {
        os_free(wbuf);
        os_calloc((size_t)(buf_bytes / sizeof(WCHAR)) + 2, sizeof(WCHAR), wbuf);

        memset(&info, 0, sizeof(info));
        info.ProcessId = (PVOID)(ULONG_PTR)pid;
        info.ImageName.Length = 0;
        info.ImageName.MaximumLength = buf_bytes;
        info.ImageName.Buffer = wbuf;

        status = pfnNtQuery(VINDEX_SYS_PROCESS_ID_INFORMATION,
                            &info,
                            (ULONG)sizeof(info),
                            NULL);
        if (last_status) {
            *last_status = status;
        }

        if (VINDEX_NT_SUCCESS(status)) {
            size_t nt_wchars = (size_t)(info.ImageName.Length / sizeof(WCHAR));
            int ok = 0;

            /* Syscall succeeded: never fall back to OpenProcess even when ImageName
             * is empty (minimal/kernel/pico processes such as Registry or Memory Compression). */
            *handled = 1;

            if (nt_wchars > 0 && info.ImageName.Buffer != NULL) {
                size_t cap_wchars = (size_t)(buf_bytes / sizeof(WCHAR));

                if (nt_wchars > cap_wchars) {
                    nt_wchars = cap_wchars;
                }
                wbuf[nt_wchars] = L'\0';
                ok = vindex_nt_path_to_win32_utf8(wbuf, nt_wchars, out, out_len);
            }

            os_free(wbuf);
            return ok;
        }

        if (status == VINDEX_STATUS_INVALID_CID) {
            /* PID has already exited; do not call OpenProcess. */
            *handled = 1;
            os_free(wbuf);
            return 0;
        }

        if (status == VINDEX_STATUS_INFO_LENGTH_MISMATCH) {
            USHORT needed = info.ImageName.MaximumLength;

            if (needed > buf_bytes) {
                if (needed > 0xFFFEU) {
                    needed = 0xFFFEU;
                } else if ((needed & 1U) != 0U) {
                    needed = (USHORT)(needed + 1U);
                }
                buf_bytes = needed;
                continue;
            }
        }

        /* Syscall unsupported/unthunked (e.g. older Windows or non-thunked WOW64) or NT error:
         * leave *handled = 0 so the Vista+ QueryFullProcessImageNameW fallback runs. */
        break;
    }

    os_free(wbuf);
    return 0;
}

int w_win32_get_process_path(DWORD pid, char *out, size_t out_len)
{
    HMODULE hKernel32;
    FARPROC proc;
    pfn_query_full_process_image_name_w_t pfnQueryFullName = NULL;
    vindex_ntstatus_t nt_status = 0;
    int handled = 0;

    if (!out || out_len == 0) {
        return 0;
    }
    out[0] = '\0';

    /* Quiet fast-path for kernel pseudo-PIDs (System Idle = 0, System = 4). */
    if (pid == 0 || pid == 4) {
        return 0;
    }

    /* Primary path (Vista+ / Server 2008+ / Win10/11/2016+): handle-free
     * NtQuerySystemInformation(SystemProcessIdInformation = 0x58). */
    if (vindex_query_path_nt(pid, out, out_len, &handled, &nt_status)) {
        return 1;
    }
    if (handled) {
        return 0;
    }

    /* Emit a single diagnostic entry if handle-free class 0x58 ever falls back
     * (so Test D / ossec.log immediately surfaces any unthunked WOW64 build). */
    if (InterlockedCompareExchange(&vindex_nt_fallback_logged, 1, 0) == 0) {
        mtinfo(ARGV0,
               "w_win32_get_process_path: NtQuerySystemInformation(0x58) returned 0x%08lx; "
               "falling back to OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION) + QueryFullProcessImageNameW.",
               (unsigned long)nt_status);
    }

    /* Secondary fallback (Vista+):
     * query-only PROCESS_QUERY_LIMITED_INFORMATION (0x1000) + QueryFullProcessImageNameW. */
    hKernel32 = GetModuleHandleA("kernel32.dll");
    if (hKernel32) {
        proc = GetProcAddress(hKernel32, "QueryFullProcessImageNameW");
        if (proc) {
            memcpy(&pfnQueryFullName, &proc, sizeof(pfnQueryFullName));
        }
    }

    if (pfnQueryFullName) {
        HANDLE hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);

        if (hproc) {
            const DWORD wbuf_cap = 4096;
            WCHAR *wbuf = NULL;
            DWORD cch = wbuf_cap;
            int ok = 0;

            os_calloc(wbuf_cap, sizeof(WCHAR), wbuf);
            if (pfnQueryFullName(hproc, 0, wbuf, &cch) && cch > 0 && cch < wbuf_cap) {
                wbuf[cch] = L'\0';
                ok = vindex_wide_to_utf8_buf(wbuf, out, out_len);
            }

            os_free(wbuf);
            CloseHandle(hproc);
            return ok;
        }
        return 0;
    }

    /* Legacy fallback (Windows XP / Server 2003 only, where neither 0x58 nor
     * QueryFullProcessImageNameW exists). */
    {
        HANDLE hmod = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, pid);

        if (hmod != INVALID_HANDLE_VALUE) {
            MODULEENTRY32 m_entry;
            int ok = 0;

            m_entry.dwSize = sizeof(MODULEENTRY32);
            if (Module32First(hmod, &m_entry) && m_entry.szExePath[0] != '\0') {
                snprintf(out, out_len, "%s", m_entry.szExePath);
                ok = 1;
            }
            CloseHandle(hmod);
            return ok;
        }
    }

    return 0;
}

/* Get list of win32 processes */
OSList *w_os_get_process_list()
{
    OSList *p_list = NULL;
    HANDLE hsnap;
    PROCESSENTRY32 p_entry;
    p_entry.dwSize = sizeof(PROCESSENTRY32);

    /* Make a snapshot of every process */
    hsnap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (hsnap == INVALID_HANDLE_VALUE) {
        mterror(ARGV0, "CreateToolhelp32Snapshot");
        return (NULL);
    }

    /* Get first and second processes -- system entries */
    if (!Process32First(hsnap, &p_entry) && !Process32Next(hsnap, &p_entry)) {
        mterror(ARGV0, "Process32First");
        CloseHandle(hsnap);
        return (NULL);
    }

    /* Create process list */
    p_list = OSList_Create();
    if (!p_list) {
        CloseHandle(hsnap);
        mterror(ARGV0, LIST_ERROR);
        return (NULL);
    }

    /* Get each process name and path */
    while (Process32Next(hsnap, &p_entry)) {
        char *p_name;
        char *p_path;
        char path_buf[OS_SIZE_4096 + 1];
        W_Proc_Info *p_info;

        /* Set process name */
        os_strdup(p_entry.szExeFile, p_name);

        if (w_win32_get_process_path(p_entry.th32ProcessID, path_buf, sizeof(path_buf))) {
            os_strdup(path_buf, p_path);
        } else {
            os_strdup(p_name, p_path);
        }

        os_calloc(1, sizeof(W_Proc_Info), p_info);
        p_info->p_name = p_name;
        p_info->p_path = p_path;
        OSList_AddData(p_list, p_info);
    }

    CloseHandle(hsnap);
    return (p_list);
}

typedef BOOL (WINAPI *LPFN_WOW64DISABLEWOW64FSREDIRECTION)(PVOID *OldValue);

void SafeWow64DisableWow64FsRedirection(PVOID *oldValue) {
    LPFN_WOW64DISABLEWOW64FSREDIRECTION Wow64DisableWow64FsRedirection = NULL;
    HMODULE kernel32 = GetModuleHandle(TEXT("kernel32.dll"));
    if (kernel32) {
        Wow64DisableWow64FsRedirection = (LPFN_WOW64DISABLEWOW64FSREDIRECTION)GetProcAddress(kernel32, "Wow64DisableWow64FsRedirection");
    }
    if (Wow64DisableWow64FsRedirection) {
        // The Wow64DisableWow64FsRedirection function is supported
        Wow64DisableWow64FsRedirection(oldValue);
    }
}

#endif
