# Vindex agent packaging

Vindex-branded endpoint agent installers for Windows (MSI), Linux (deb/rpm with auditd) and macOS
(pkg). They are built from branch `vindex/4.14.9`, which is upstream Wazuh `v4.14.9` plus
Vindex branding and the files in this directory.

**Why 4.14.9 and not `main`:** `main` is Wazuh 5.1.0-alpha. A Wazuh manager refuses agents newer
than itself, and the live manager is 4.14.9. Agent releases follow the manager version, so the
next branch is cut when the manager is upgraded.

## What the customer gets

| | Windows | Linux | macOS |
| --- | --- | --- | --- |
| Package | `vindex-agent-4.14.9-8.msi` (x86/x64) | `vindex-agent_4.14.9-1_{amd64,arm64}.deb`, `vindex-agent-4.14.9-1.{x86_64,aarch64}.rpm`, `install.sh` | `vindex-agent-4.14.9-1.{arm64,intel64}.pkg` |
| Enrolment | `INSTALL_CODE=` or install-code page | `install.sh --code` or `vindex-agent enrol` | `vindex-agent enrol` |
| Telemetry extras | Native Windows `Sysmon` optional feature when present (Win11 / Server 2025), else verified Sysinternals Sysmon with `sysmon-baseline.xml`; `TaskScheduler/Operational` enabled; audit policy for 4698 and 4624/4625, plus 4688 (with command line) when Sysmon is not running | auditd + `50-soc-audit.rules`, audit.log collected | none (unified logs from the agent) |
| SOC response scripts | `soc-block-ip*`, `soc-hash-file`, `soc-investigate-ip` | `soc-block-ip` | none |
| Housekeeping | `Vindex Sysmon archive purge` task (purges retired `C:\viktrix-sysmon`, removes legacy prune tasks); Sysmon log capped at 256 MB, overwriting | none | none |

"Wazuh" is replaced wherever a customer sees it: product name, publisher, Add/Remove Programs,
Windows service name (`VindexSvc`, display name `Vindex Agent`), Windows primary daemon binary
(`vindex-agent.exe`), file properties, the agent manager window, Start menu, installer pages,
package metadata, systemd description, and CLI output. Deliberately unchanged:
- **Paths and internal/Linux contracts:** Windows install directory (`C:\Program Files (x86)\ossec-agent\`),
  Windows helper filenames (`win32ui.exe`, `agent-auth.exe`, `manage_agents.exe`, `restart-wazuh.exe`),
  `ARGV0="wazuh-agent"` (`wazuh-agent.state`), MSI `UpgradeCode` (`F495AC57-7BDE-4C4B-92D8-DBE40A9AA5A0`),
  Linux `wazuh-agent` unit/binaries, the `wazuh` user and group, the `audit-wazuh-*` audit keys, and
  the agent's manager wire protocol banner (`Wazuh v4.14.9`). Upgrades, manager active-response
  contracts, and SOC rules depend on them.
- **GPL attribution:** the copyright notices and "Based on Wazuh" lines stay.

Assets from soc-ai-triage are copied unchanged (see `manifest.json`, `assets_from`): the Sysmon
baseline, the SOC active-response scripts and the Linux audit rules. When they change there,
re-copy them here and rebuild.

## Building

All builds run on Linux with Docker, except macOS, which needs a Mac or a macOS CI runner.
`<upstream>` holds the official 4.14.9-1 packages; every build checks them against the SHA-512
values in `manifest.json`.

```bash
packages/vindex/windows/build-windows-msi.sh ~/build/win ~/build/dist
```
```bash
VINDEX_DOWNLOAD_BASE=https://<bucket-host>/agent/4.14.9-1 packages/vindex/linux/build-linux-packages.sh <upstream> ~/build/dist
```
```bash
packages/vindex/macos/build-macos-pkg.sh <upstream> ~/build/dist
```

- **Windows:** cross-compiles the agent from this tree (upstream mingw builder), stages unstripped
  debug symbols, strips compiled PEs with `i686-w64-mingw32-strip --strip-unneeded` (shrinking the
  MSI from ~38 MB to ~6–8 MB while verifying `DllCharacteristics`, non-debug sections, Export
  Directory, and `.rsrc` integrity), optionally runs external host Authenticode signing hooks outside
  Docker/Wine, packs `vindex-agent-4.14.9-<rev>-win-debug-symbols.tar.xz` indexed by both stripped and
  final post-signing `shipped_sha256`, then links the MSI with WiX 3.14 under Wine
  (`windows/msi-builder`, `embed_cab.py`) and enforces the MSI table leak/sequence gate.
  - **Rebuilding without C changes:** `SKIP_COMPILE=1` reuses
    `<work>/vindex-agent-4.14.9-<rev>-win-compiled.zip`, and the MSI is linked from the sources
    *inside that zip*. Copy the previous revision's zip under the new name and refresh every changed
    installer file in it (`src/win32/wazuh-installer.wxs`, `packages/vindex/windows/*.ps1|*.vbs`,
    `packages/vindex/common/sysmon/sysmon-baseline.xml`), or the MSI ships the old scripts.
  - **Upgrade & rollback notes:** Close `services.msc` before upgrading or rolling back between `-1`
    (`WazuhSvc`) and `-2` (`VindexSvc`) to avoid SCM `ERROR_SERVICE_MARKED_FOR_DELETE` (1072) handle
    locks. Because the already-shipped `-1` MSI's `CheckSvcRunning` only queries `OssecSvc` and
    `WazuhSvc` (not `VindexSvc`), an emergency MSI rollback `-2 -> -1` installs `WazuhSvc` stopped
    and must start it explicitly: `msiexec /i vindex-agent-4.14.9-1.msi /qn && sc start WazuhSvc`.
  - **Process enumeration notes (`CASE-12`):** `rootcheck` and `SCA` resolve process paths via
    handle-free `NtQuerySystemInformation(0x58)` (logging once to `ossec.log` if an environment ever
    falls back to `OpenProcess(0x1000)`). Expect a one-off SCA/rootcheck baseline delta on first scan
    after upgrading from `-1` because 64-bit processes now resolve full paths rather than falling back
    to bare executable names. `syscollector` (`sysInfoWin.cpp`) retains its separate
    `PROCESS_QUERY_INFORMATION | PROCESS_VM_READ` open (tracked as a follow-up slice; not a `CASE-12`
    `92900`/`92910`/`92920` trigger).
- **Linux:** repackages the official packages as `vindex-agent` and writes `install.sh` with
  this build's checksums pinned.
- **macOS:** wraps the official signed component in a Vindex product archive and adds
  `/usr/local/bin/vindex-agent`. Set `VINDEX_INSTALLER_IDENTITY` and `VINDEX_NOTARY_PROFILE` to
  sign and notarise.

## Upgrading an installed Windows agent

**What an upgrade keeps.** Every Vindex MSI has the same `UpgradeCode`, so running a newer MSI
is a major upgrade in place: the old product is removed and the new one installed in one
transaction, without a reboot.
- `client.keys` (the agent ID and key) is never an MSI component, and the remove-all cleanup is
  skipped during an upgrade, so it stays.
- `ossec.conf` is `NeverOverwrite`/`Permanent`, so it stays byte for byte. The upstream `config`
  action, which writes the manager, ports and enrolment block from `VINDEX_*`/`INSTALL_CODE`,
  runs **only on a fresh install** (`NOT WIX_UPGRADE_DETECTED`). On an upgrade those properties are
  ignored, though an `INSTALL_CODE` is still decoded and an expired or invalid code fails the
  upgrade.
- The agent group lives on the manager with the agent ID, so it is kept too.
- `VindexSvc` is started again at the end only if it was running before.
- The endpoint setup step (audit policy, Sysmon, prune task) runs on every install and upgrade.

```powershell
# Plain in-place upgrade (keeps agent ID, key, group and ossec.conf)
msiexec /i vindex-agent-4.14.9-7.msi /qn /l*v C:\Windows\Temp\vindex-upgrade.log
# Also replace an existing Sysmon config with the bundled baseline
msiexec /i vindex-agent-4.14.9-7.msi SYSMON_CONFIG=replace /qn /l*v C:\Windows\Temp\vindex-upgrade.log
```

**Moving an agent to another manager or port: `VINDEX_RECONFIGURE=1`.** This applies on an upgrade
or on a re-run of the installed version (`msiexec /i` of the same MSI). It rewrites only these
parts of the existing `ossec.conf`, keeping `client.keys` and every other line:
- `<client><server>` `address`, `port` and `protocol`;
- `<client><enrollment>` `manager_address` and `port`.

The values come from `VINDEX_MANAGER`, `VINDEX_MANAGER_PORT`, `VINDEX_PROTOCOL`,
`VINDEX_REGISTRATION_SERVER` and `VINDEX_REGISTRATION_PORT`, or from the `INSTALL_CODE` fields
`m`, `p`, `r` and `rp`. Explicit properties win.
- **Ports.** With properties only, a port that is not given keeps its current value. With an
  `INSTALL_CODE`, a code without `p` or `rp` means 1514 or 1515, so a code always sets both
  ports (unless `VINDEX_MANAGER_PORT` or `VINDEX_REGISTRATION_PORT` is given). Moving back to a
  manager on the default ports with that manager's code therefore drops 1524/1525.
- **Flag value.** Only `1` moves the agent. `0` means off. Any other value (`yes`, `true`) fails
  the install with nothing changed, instead of quietly running a plain upgrade.

How it behaves:
- **Validation.** Values pass the install-code checks (no XML metacharacters; a manager list with
  no empty item, so `host,`, `,host` and `a,,b` are refused; exactly one enrolment server; ports 1
  to 65535; protocol `tcp` or `udp`) before anything changes. The checks run before
  InstallInitialize, so on an upgrade a refusal stops the install before the installed version is
  removed. An invalid value, or the flag with no value, fails the install with nothing changed. A
  fresh install applies the same checks to the final manager, enrolment server, ports and protocol
  (explicit, legacy `ADDRESS`/`AUTHD_SERVER`/... or from the code).
- **Comments.** If the `<client>` section of `ossec.conf` contains an XML comment, the move is
  refused and the install fails with `ossec.conf` unchanged (a commented `<server>` could be
  mistaken for the live one). Remove the comment and run it again. Commented-out sections outside
  `<client>` are ignored.
- **Backup.** `ossec.conf` is first copied to `vindex-reconfigure-<timestamp>-ossec.conf` in the
  install folder. The change is logged in `vindex\setup.log` as old → new servers and enrolment.
  If the install fails afterwards, a rollback action restores the backup.
- **Multiple managers.** A new address list replaces all `<server>` blocks; each new block is
  cloned from the first old one.
- **Enrolment.** Without `VINDEX_REGISTRATION_SERVER`, an existing enrolment `manager_address`
  follows the first new manager address. An enrolment port is written only when it is given
  (a code-driven move always gives one; see Ports above).
- **Restart.** On an upgrade the service restarts as usual. On a re-run of the same version, a
  running `VindexSvc` is restarted.
- **Fresh install.** The flag is not needed: the fresh-install action already writes these values.

```powershell
# Upgrade and move to a second on-prem Vindex VM behind the same public address
# (WAN 1524 -> VM:1514 agent traffic, WAN 1525 -> VM:1515 enrolment)
msiexec /i vindex-agent-4.14.9-7.msi VINDEX_RECONFIGURE=1 VINDEX_MANAGER=agent.example.com VINDEX_MANAGER_PORT=1524 VINDEX_REGISTRATION_SERVER=agent.example.com VINDEX_REGISTRATION_PORT=1525 /qn /l*v C:\Windows\Temp\vindex-move.log
```

A different manager does not know this agent's key. Unless the agent's `client.keys` entry is
imported on the new manager (same ID, name and key), the new manager refuses the agent. With an
enrolment block, the agent then enrols again, gets a new ID on the new manager, and replaces
`client.keys`. That is why the enrolment port must point at the new VM (1525 above). Without it,
re-enrolment goes to port 1515 on the shared public address, which is the old VM.

**Rollback** to an older revision: `msiexec /i vindex-agent-4.14.9-4.msi /qn` (downgrades are
allowed). The downgrade keeps:
- `client.keys`;
- a reconfigured `ossec.conf` (restore the `vindex-reconfigure-*-ossec.conf` backup by hand if
  needed);
- the audit policy that -5 or -6 set.

The -4 uninstaller does not know the stored audit values and deletes them without restoring them.

**Manager-pushed upgrades (Vindex WPK over `PUT /agents/upgrade_custom`).** Upstream `CN=Wazuh CA`
is evicted from `etc/wpk_root.pem`; builds require a Vindex dual-root RSA-4096 CA bundle via
`VINDEX_WPK_ROOT_PEM` (or committed production roots). Pack, verify, and preflight WPKs with
`packages/vindex/tools/vindex_wpk.py` (`build`, `verify`, `preflight` enforcing
`target_base_version <= live_manager_version`). Never use `PUT /agents/upgrade` (Wazuh public repo).
On Windows, `src/win32/do_upgrade.ps1` snapshots the installed `LocalPackage` MSI to
`vindex\rollback\last-good.msi` (`SYSTEM`/`Administrators` ACL), enforces a 90 s health gate
(`vindex\manifest.json`, `VindexSvc` Running, fresh `wazuh-agent.state` `connected`, and Sysmon
Running when `SysmonInstalledByVindex=1`), rolls back automatically on failure, and emits an
HKDF-SHA256-authenticated `vindex_update_v: 1` receipt to `active-response\active-responses.log`.
On Linux, `src/init/pkg_installer.sh` selects `vindex-agent*` packages first and applies the same
60 s reconnect check, N-1 rollback via `/var/ossec/vindex/rollback/last-good.{deb,rpm}`, and receipt.

## Hosting in the bucket

Publish everything for one release under a versioned prefix, and never overwrite a released file:

```
agent/4.14.9-1/install.sh
agent/4.14.9-1/vindex-agent-4.14.9-1.msi
agent/4.14.9-1/vindex-agent_4.14.9-1_amd64.deb   (and arm64)
agent/4.14.9-1/vindex-agent-4.14.9-1.x86_64.rpm  (and aarch64)
agent/4.14.9-1/vindex-agent-4.14.9-1.arm64.pkg   (and intel64)
agent/4.14.9-1/*.sha512
agent/latest/install.sh                          (copy of the current release's install.sh)
```

- Serve over HTTPS only (install.sh refuses plain HTTP), with public read on these objects and
  nothing else in the bucket.
- `VINDEX_DOWNLOAD_BASE` must be the exact versioned prefix (`https://…/agent/4.14.9-1`).
  `install.sh` downloads `$VINDEX_DOWNLOAD_BASE/<package>` and checks it against its pinned
  SHA-512. The URL is only baked in at build time, so set it before building.
- Short cache lifetime for `latest/`, long (immutable) for versioned paths.
- Content types: `application/x-msi`, `application/vnd.debian.binary-package`,
  `application/x-rpm`, `application/octet-stream` for `.pkg`, `text/x-shellscript` for `install.sh`.
- The console's download buttons and commands (DeviceSetupSheet) should point at the bucket. It
  currently shows the placeholder `get.vindex.example`.

## Release checklist

1. Manager version still matches the agent (agents must not be newer than the manager).
2. Build all three platforms from a clean `vindex/<version>` checkout. Record the commit.
3. **Sign:**
   - Windows: Authenticode-sign the `.exe`/`.dll` files and the MSI with the Viktrix
     code-signing certificate (EV certificates avoid SmartScreen warnings).
   - macOS: Developer ID Installer signing plus notarisation.
   - Linux (optional): GPG-sign packages, or serve an apt/yum repository.
   - Unsigned builds work for testing only.
4. Windows: run ICE validation on a Windows host (the Linux build skips it).
5. Smoke-test on clean VMs (Windows 10/11 and Server 2019/2022, Ubuntu 22.04/24.04, RHEL/Rocky 9,
   macOS 14/15):
   - silent and interactive install, then the device appears in the console;
   - uninstall leaves no task and removes Sysmon only if this installer added it;
   - upgrade over an existing Wazuh agent keeps its agent ID.
6. Upload to the bucket under the versioned prefix, then update `latest/`.
7. Publish the source for this release (`vindex/<version>` branch). The agent is GPLv2, so
   customers receiving binaries are entitled to the corresponding source.

## Known gaps (need decisions or other repos)

- **Enrolment is open.** The manager's authd has `use_password no`, so anyone who can reach port
  1515 can enrol into any tenant group. Fix this before internet-facing customers install (see
  `docs/install-code.md`).
- **The console cannot issue install codes yet** (#961/B17). The contract is
  `docs/install-code.md`, with a reference encoder in `tools/make_install_code.py`.
- **`soc-block-ip` signed acknowledgements:** the sidecar (`soc-block-ip.secrets.json`) needs the
  agent ID the manager assigns *after* enrolment, so no installer can write it. The scripts are
  installed, but signed-ack containment stays off until the backend delivers the sidecar per
  agent. Stock `netsh`/`firewall-drop` responses are unaffected.
- **Collection config comes from the tenant's group `agent.conf`.** The Windows installer does not
  add a Sysmon `<localfile>`: a local copy would win over the group's filtered one and undo its
  noise suppression. Every tenant group's `agent.conf` must carry the Sysmon and
  Security channels (see the `acme` group). Linux adds audit.log locally, because both copies are
  identical.
- **Manager-pushed upgrades (WPK):** Endpoints on `<= 4.14.9-7` still trust `CN=Wazuh CA` and
  require one MSI/DEB/RPM upgrade to `>= 4.14.9-8` carrying Vindex's `wpk_root.pem` before receiving
  Vindex-signed WPKs over `PUT /agents/upgrade_custom`.
- **Sysmon is never bundled in the MSI** (the Sysinternals licence restricts redistribution). When
  Sysmon is absent, `vindex-endpoint-setup.ps1` prefers the Windows-native `Sysmon` optional
  feature on Windows 11 / Server 2025 when present (`Get-WindowsOptionalFeature` /
  `Enable-WindowsOptionalFeature -NoRestart`), verifies Microsoft's Authenticode signature on the
  binary, and applies `sysmon-baseline.xml`. On OS builds without the native feature (or if
  enabling it is unavailable), it falls back unchanged to `SYSMON_ZIP=<path to Sysmon.zip>` or an
  Authenticode-verified Sysinternals download (`O=Microsoft Corporation`). When Sysmon is already
  present, its configuration is left alone unless `SYSMON_CONFIG=replace` is passed; `SYSMON=required`
  makes a missing Sysmon fail the install.
- **macOS:** one package per architecture, because both official components share one identifier.
  The console needs an arm64/Intel choice, or a universal package as follow-up work. Full Disk
  Access for the agent is granted by the customer or through an MDM privacy profile.

## Installer reference

**Windows MSI properties:**
- `INSTALL_CODE`
- `VINDEX_MANAGER`, `VINDEX_AGENT_GROUP`, `VINDEX_REGISTRATION_SERVER`,
  `VINDEX_REGISTRATION_PORT`, `VINDEX_REGISTRATION_PASSWORD`, `VINDEX_AGENT_NAME`,
  `VINDEX_MANAGER_PORT`, `VINDEX_PROTOCOL`
- `SYSMON` (`install` | `required` | `skip`), `SYSMON_CONFIG` (`auto` | `keep` | `replace`), `SYSMON_ZIP`
- `AUDIT_POLICY` (`apply` | `skip`): see below
- `VINDEX_RECONFIGURE=1`: on an upgrade or re-run, point the existing `ossec.conf` at the given
  manager and ports (see "Upgrading an installed Windows agent")

**Audit policy (`AUDIT_POLICY=apply`, the default; every install and upgrade).** `auditpol`
addresses each subcategory by GUID, so this works in any display language. It runs after the
Sysmon step and turns on:
- Other Object Access Events success (4698 scheduled-task creation);
- Logon success and failure (4624/4625);
- only when no Sysmon service (`Sysmon`, `Sysmon64`, `Sysmon64a`) is running: Process Creation
  success (4688), plus
  `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit\ProcessCreationIncludeCmdLine_Enabled=1`.
  Sysmon event 1 already records every launch; 4688 next to it doubles each one. This follows
  the running service, not `SYSMON`: with `SYSMON=skip` and a customer Sysmon running, 4688 is
  not turned on either.

When Sysmon is running and an earlier revision (4.14.9-5) turned 4688 on, the install puts back
the value found before that change, but only while 4688 is readable and still holds what Vindex
set; the command-line value is put back with it. The stored record for 4688 is removed either way.
Apart from that it never turns a setting off. It neither enables nor changes Filtering Platform Connection or
Packet Drop (5156/5157/5152). The before and after state goes to `setup.log`. The value found
before the first change is stored under `HKLM\SOFTWARE\Viktrix\Vindex\AuditPolicy`. Uninstall
restores only the settings this installer changed, and only while they still hold the value it set.

A domain GPO that configures advanced audit policy wins at the next policy refresh. Use
`AUDIT_POLICY=skip` there and set these subcategories in the GPO. `AUDIT_POLICY=skip` changes nothing,
including the 4688 restore above.

A fresh install with a manager (`INSTALL_CODE`, `VINDEX_MANAGER` or `ADDRESS`) starts `VindexSvc`
when it finishes, so the agent enrols without a reboot. Without a manager the service stays stopped
until one is configured. A failed start does not fail the install.

The setup log is `C:\Program Files (x86)\ossec-agent\vindex\setup.log`. Secrets are hidden from
verbose MSI logs.

**Linux/macOS:** `vindex-agent enrol <code> [--name n] [--force]`, `vindex-agent status`,
`vindex-agent restart` and `vindex-agent version`. `install.sh` also takes
`--manager/--group/--password/--name`. If a Wazuh agent is already installed, `install.sh` keeps
its enrolment and does not use the code.
