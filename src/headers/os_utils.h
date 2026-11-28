/*
 * OS processes
 * Copyright (C) 2015, Wazuh Inc.
 * January 25, 2019
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#ifndef OS_UTILS_OP_H
#define OS_UTILS_OP_H

#ifdef WIN32
#include <tlhelp32.h>
#endif
/* Process struct */
typedef struct W_Proc_Info {
    char *p_name;
    char *p_path;
} W_Proc_Info;


char *w_os_get_runps(const char *ps, int mpid);
/* Get list of Unix processes */
OSList *w_os_get_process_list();
/* Check if a file exists */
int w_is_file(const char * const file);
/* Delete the process list */
int w_del_plist(OSList *p_list);

#ifdef WIN32
/* Resolve a Windows process executable path without opening PROCESS_ALL_ACCESS handles.
 * Primary: handle-free NtQuerySystemInformation(SystemProcessIdInformation = 0x58) + QueryDosDeviceW.
 * Fallback: Vista+ OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION = 0x1000) + QueryFullProcessImageNameW.
 * Legacy XP fallback: CreateToolhelp32Snapshot(TH32CS_SNAPMODULE).
 * Returns 1 on success (out NUL-terminated), 0 on failure. */
int w_win32_get_process_path(DWORD pid, char *out, size_t out_len);

/* Executes Wow64DisableWow64FsRedirection if the OS version supports it */
void SafeWow64DisableWow64FsRedirection(PVOID *oldValue);
#endif

#endif /* OS_UTILS_OP_H */
