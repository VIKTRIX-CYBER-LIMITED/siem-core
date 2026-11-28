/* Copyright (C) 2015, Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All right reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifdef WIN32
#include "shared.h"
#include "rootcheck.h"

#include <tlhelp32.h>

/* Get list of win32 processes */
OSList *os_get_process_list()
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

        if (CloseHandle(hsnap) == 0) {
            mdebug2("Can't close handle");
        }

        return (NULL);
    }

    /* Create process list */
    p_list = OSList_Create();
    if (!p_list) {
        if (CloseHandle(hsnap) == 0) {
            mdebug2("Can't close handle");
        }

        mterror(ARGV0, LIST_ERROR);
        return (NULL);
    }

    /* Get each process name and path */
    while (Process32Next(hsnap, &p_entry)) {
        char *p_name;
        char *p_path;
        char path_buf[OS_SIZE_4096 + 1];
        Proc_Info *p_info;

        /* Set process name */
        os_strdup(p_entry.szExeFile, p_name);

        /* Resolve executable path via handle-free SystemProcessIdInformation (0x58)
         * instead of TH32CS_SNAPMODULE (which opens PROCESS_ALL_ACCESS 0x1fffff
         * and fails ERROR_PARTIAL_COPY from WOW64 against 64-bit targets). */
        if (w_win32_get_process_path(p_entry.th32ProcessID, path_buf, sizeof(path_buf))) {
            os_strdup(path_buf, p_path);
        } else {
            os_strdup(p_name, p_path);
        }

        os_calloc(1, sizeof(Proc_Info), p_info);
        p_info->p_name = p_name;
        p_info->p_path = p_path;
        OSList_AddData(p_list, p_info);
    }

    if (CloseHandle(hsnap) == 0) {
        mdebug2("Can't close handle");
    }

    return (p_list);
}

#endif /* WIN32 */
