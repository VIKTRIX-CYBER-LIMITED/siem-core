/* Copyright (C) 2015, Wazuh Inc.
 * Copyright (C) 2009 Trend Micro Inc.
 * All rights reserved.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation
 */

#ifndef OS_WIN_H
#define OS_WIN_H

/* Single C source of truth for the Windows SCM service name. */
#ifndef VINDEX_SERVICE_NAME
#define VINDEX_SERVICE_NAME "VindexSvc"
#endif

/* Install the Vindex agent service */
int InstallService(char *path);

/* Uninstall the WAZUH-HIDS agent service */
int UninstallService();

/* Check if the WAZUH-HIDS agent service is running
 * Returns 1 on success (running) or 0 if not running
 */
int CheckServiceRunning();

/* Start WAZUH-HIDS service */
int os_start_service();

/* Stop WAZUH-HIDS service */
int os_stop_service();

/* Start the process from the services */
int os_WinMain(int argc, char **argv);

/* Locally start the process (after the services initialization) */
int local_start();

#endif /* OS_WIN_H */
