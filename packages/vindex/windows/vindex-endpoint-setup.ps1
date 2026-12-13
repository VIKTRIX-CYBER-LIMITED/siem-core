#Requires -Version 5.1
<#
.SYNOPSIS
  Vindex agent MSI post-install step: Windows audit policy, Sysmon (native optional feature or
  Microsoft-signed Sysinternals fallback), event log setup and archive purge task.

.DESCRIPTION
  Run by the MSI as SYSTEM (deferred, no impersonation) on install, upgrade and uninstall.

  - Sysmon present: with SysmonConfig=auto (default), update sysmon-baseline.xml via -c only when
    Vindex installed Sysmon (SysmonInstalledByVindex=1) and the baseline SHA-256 changed; customer-
    installed Sysmon is left alone. 'keep' always leaves existing config alone; 'replace' always
    applies sysmon-baseline.xml.
  - Write <install dir>\vindex\manifest.json recording msi_product_version, base_version,
    sysmon_baseline_sha256 and ownership for WPK post-upgrade health checks.
  - Sysmon absent: prefer the Windows-native Sysmon optional feature on Windows 11 / Server 2025
    when present (Get-WindowsOptionalFeature / Enable-WindowsOptionalFeature -NoRestart), verify
    Microsoft's Authenticode signature on the binary, and apply sysmon-baseline.xml. Otherwise fall
    back to SysmonZip (offline) or the Microsoft Sysinternals download, verify its Microsoft
    Authenticode signature and install with sysmon-baseline.xml. Sysmon64.exe is never bundled in
    the MSI (Sysinternals licence).
  - Cap Microsoft-Windows-Sysmon/Operational at SysmonLogMaxMB and let it overwrite old events.
    The log is never cleared: clearing writes "audit log cleared" events, which the SOC treats
    as defence evasion (T1070.001).
  - Enable Microsoft-Windows-TaskScheduler/Operational (disabled by default on Windows; required
    for TaskScheduler 106/140/141/142 lineage telemetry).
  - Register the daily and startup SYSTEM task 'Vindex Sysmon archive purge' using [IO.File]::Delete
    to purge any retired %SystemDrive%\viktrix-sysmon archive (copy-on-delete is disabled in
    sysmon-baseline.xml; Remove-Item failed silently on TrustedInstaller ACLs, #729 / spec 843)
    and remove earlier 'Viktrix/Vindex Sysmon archive prune' tasks.
  - Audit policy (AUDIT_POLICY=apply, the default), run after the Sysmon step: turn on Other Object
    Access Events success (4698 scheduled-task creation) and Logon success and failure
    (4624/4625). Process Creation success (4688) with the command line is turned on only when no
    Sysmon service is running: Sysmon event 1 already records every launch, and 4688 next to it
    doubles each launch. When Sysmon is running and an earlier Vindex revision turned 4688 on, the
    value found before that change is put back, but only while 4688 still holds what Vindex set.
    Subcategories are addressed by GUID, so this works on any display language. Settings that are
    already on are left on; Filtering Platform Connection and Packet Drop (5156/5157/5152) are
    never touched. The value found before the first change is stored and restored on uninstall,
    only where this installer changed it and the setting still holds what it set.
  - Uninstall removes the purge/prune tasks, removes Sysmon only if this installer installed it
    (and disables the native Windows Sysmon optional feature only if this installer enabled it),
    and puts back any audit setting this installer changed.

  Every step writes to <install dir>\vindex\setup.log.
#>
[CmdletBinding()]
param(
    [ValidateSet('install', 'uninstall')]
    [string]$Mode = 'install',
    [Parameter(Mandatory = $true)]
    [string]$InstallDir,
    # install (default): install Sysmon if absent, warn on failure.
    # required: fail the MSI when Sysmon cannot be installed. skip: do nothing with Sysmon.
    [string]$Sysmon = 'install',
    # auto (default): update sysmon-baseline.xml when SysmonInstalledByVindex=1 and hash changed;
    # keep leaves existing Sysmon config alone; replace always applies sysmon-baseline.xml.
    [string]$SysmonConfig = 'auto',
    # Local path or UNC path to Sysmon.zip for offline installs (fallback when native feature absent).
    [string]$SysmonZip = '',
    [ValidateRange(1, 4096)]
    [int]$SysmonLogMaxMB = 256,
    # apply (default) turns on the audit subcategories above; skip leaves audit policy alone, with
    # no enable and no restore (for example when a domain GPO manages advanced audit policy).
    [string]$AuditPolicy = 'apply',
    # MSI ProductVersion passed by WiX (e.g. 4.14.9.8) and recorded in vindex\manifest.json.
    [string]$ProductVersion = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Validate untrusted path arguments at the door (reject embedded control chars).
if ([string]::IsNullOrWhiteSpace($InstallDir) -or $InstallDir -match '[\x00-\x1f]') {
    throw 'InstallDir is empty or contains invalid control characters.'
}
if ($SysmonZip -and $SysmonZip -match '[\x00-\x1f]') {
    throw 'SYSMON_ZIP contains invalid control characters.'
}
if ($ProductVersion -and $ProductVersion -notmatch '^[0-9]+(\.[0-9]+){1,3}$') {
    throw "ProductVersion has invalid format: '$ProductVersion'."
}

# The MSI passes "[APPLICATIONFOLDER]." so the quoted argument never ends in a backslash.
$InstallDir = [IO.Path]::GetFullPath($InstallDir.Trim('"')).TrimEnd('\', '/')
$VindexDir = Join-Path $InstallDir 'vindex'
$LogPath = Join-Path $VindexDir 'setup.log'
$Baseline = Join-Path $VindexDir 'sysmon-baseline.xml'
$StateKey = 'HKLM:\SOFTWARE\Viktrix\Vindex'
$SysmonUrl = 'https://download.sysinternals.com/files/Sysmon.zip'
$NativeSysmonFeatureName = 'Sysmon'
$SysmonServiceNames = @('Sysmon', 'Sysmon64', 'Sysmon64a')
$SysmonChannel = 'Microsoft-Windows-Sysmon/Operational'
$TaskSchedulerChannel = 'Microsoft-Windows-TaskScheduler/Operational'
$PurgeTask = 'Vindex Sysmon archive purge'
$LegacyPruneTasks = @('Viktrix Sysmon archive prune', 'Vindex Sysmon archive prune')

if ([string]::IsNullOrWhiteSpace($Sysmon)) { $Sysmon = 'install' }
if ([string]::IsNullOrWhiteSpace($SysmonConfig)) { $SysmonConfig = 'auto' }
if ([string]::IsNullOrWhiteSpace($AuditPolicy)) { $AuditPolicy = 'apply' }
$Sysmon = $Sysmon.ToLowerInvariant()
$SysmonConfig = $SysmonConfig.ToLowerInvariant()
$AuditPolicy = $AuditPolicy.ToLowerInvariant()
if ($Sysmon -notin @('install', 'required', 'skip')) { throw "SYSMON must be install, required or skip (got '$Sysmon')." }
if ($SysmonConfig -notin @('auto', 'keep', 'replace')) { throw "SYSMON_CONFIG must be auto, keep or replace (got '$SysmonConfig')." }
if ($AuditPolicy -notin @('apply', 'skip')) { throw "AUDIT_POLICY must be apply or skip (got '$AuditPolicy')." }

New-Item -ItemType Directory -Force -Path $VindexDir | Out-Null

function Write-Log([string]$Message) {
    $line = '{0:u} {1}' -f (Get-Date).ToUniversalTime(), $Message
    Add-Content -LiteralPath $LogPath -Value $line -Encoding UTF8
    Write-Host $line
}

function Initialize-RegistryKey([string]$Path) {
    # New-Item -Force on an existing registry key recreates it empty, losing its values and
    # subkeys (the stored audit and Sysmon state). Create the key only when it is missing.
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -Path $Path -Force | Out-Null }
}

function Get-NativeSystem32Dir {
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
        $sysnative = Join-Path $env:windir 'Sysnative'
        if (Test-Path -LiteralPath $sysnative -PathType Container) { return $sysnative }
    }
    return (Join-Path $env:windir 'System32')
}

function Get-SysmonService {
    # Native Windows Sysmon installs as Sysmon; standalone installs as Sysmon/Sysmon64/Sysmon64a.
    return Get-Service -Name $SysmonServiceNames -ErrorAction SilentlyContinue |
        Select-Object -First 1
}

function Test-SysmonActive {
    # Observed state, read after the Sysmon step: a stopped or disabled Sysmon records nothing.
    $s = Get-SysmonService
    return [bool]($s -and ([string]$s.Status -in @('Running', 'StartPending')))
}

function Get-SysmonBinaryName {
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { return 'Sysmon64a.exe' }
    if ([Environment]::Is64BitOperatingSystem) { return 'Sysmon64.exe' }
    return 'Sysmon.exe'
}

function Find-NativeSysmonBinary {
    # Look ONLY in native System32 (never PATH or user-writable locations).
    $sys32 = Get-NativeSystem32Dir
    foreach ($candidateName in @('sysmon.exe', 'Sysmon64.exe', 'Sysmon64a.exe')) {
        $path = Join-Path $sys32 $candidateName
        if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    }
    return $null
}

function Resolve-ExecutablePath([string]$RawPath) {
    if ([string]::IsNullOrWhiteSpace($RawPath)) { return $null }
    $expanded = [Environment]::ExpandEnvironmentVariables($RawPath.Trim())
    $candidate = $null
    if ($expanded -match '^"([^"]+\.exe)"') {
        $candidate = $Matches[1]
    } elseif ($expanded -match '^(\S+\.exe)(?:\s|$)') {
        $candidate = $Matches[1]
    } elseif ($expanded -match '^(.+?\.exe)(?:\s|$)') {
        $candidate = $Matches[1]
    }
    if ($candidate -and (Test-Path -LiteralPath $candidate -PathType Leaf)) {
        return $candidate
    }
    return $null
}

function Resolve-InstalledSysmonBinary([object]$Service) {
    # Resolve from the service's registry ImagePath (strict allow-list on service name, no WQL
    # string interpolation), then check native System32 and %windir%\<service>.exe.
    if ($Service -and ([string]$Service.Name -in $SysmonServiceNames)) {
        $svcKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\' + [string]$Service.Name
        $svcItem = Get-ItemProperty -LiteralPath $svcKey -Name 'ImagePath' -ErrorAction SilentlyContinue
        if ($svcItem -and $svcItem.PSObject.Properties['ImagePath']) {
            $fromReg = Resolve-ExecutablePath ([string]$svcItem.ImagePath)
            if ($fromReg) { return $fromReg }
        }
        $winBin = Join-Path $env:windir ([string]$Service.Name + '.exe')
        if (Test-Path -LiteralPath $winBin -PathType Leaf) { return $winBin }
    }
    $native = Find-NativeSysmonBinary
    if ($native) { return $native }
    return $null
}

function Assert-MicrosoftSigned([string]$Path) {
    # Fail closed: require an existing leaf file with Valid Authenticode (embedded or OS catalog)
    # signed by O=Microsoft Corporation (exact RDN match) before any execution.
    if ([string]::IsNullOrWhiteSpace($Path) -or -not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Sysmon binary not found for signature verification: $Path"
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if (-not $sig -or $sig.Status -ne 'Valid' -or -not $sig.SignerCertificate -or
        $sig.SignerCertificate.Subject -notmatch '(^|,\s*)O=Microsoft Corporation(,|$)') {
        $status = if ($sig) { [string]$sig.Status } else { 'Missing' }
        $subject = if ($sig -and $sig.SignerCertificate) { [string]$sig.SignerCertificate.Subject } else { 'none' }
        throw "Sysmon binary $Path is not validly signed by Microsoft (Status=$status, Subject=$subject)."
    }
    # Publisher alone is not identity: any Microsoft-signed binary (a renamed LOLBin in a supplied
    # SysmonZip) would pass the check above. Require the Sysmon product name too (fail closed).
    # Proven on DEMO-WIN 12-12: inbox Sysmon 15.22 and Sysinternals both report 'Sysinternals Sysmon'.
    $product = [string](Get-Item -LiteralPath $Path).VersionInfo.ProductName
    if ($product -ne 'Sysinternals Sysmon') {
        throw "Binary $Path is Microsoft-signed but is not Sysmon (ProductName=$product)."
    }
}

function Invoke-SignedSysmon([string]$Path, [string[]]$Arguments, [switch]$AllowNonZero) {
    # Single authoritative execution door for every Sysmon binary: verify Microsoft Authenticode
    # immediately before execution, pass an explicit argument array (no string-built commands),
    # and fail closed on invalid signature or non-zero exit.
    Assert-MicrosoftSigned $Path
    Write-Log "Verified Microsoft signature on Sysmon binary $Path."
    $prevPref = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    $out = @()
    $code = 0
    try {
        $out = @(& $Path @Arguments 2>&1 | ForEach-Object { "$_" })
        $code = $LASTEXITCODE
    } finally {
        $ErrorActionPreference = $prevPref
    }
    if ($code -ne 0 -and -not $AllowNonZero) {
        throw "Sysmon ($Path $($Arguments -join ' ')) exit ${code}: $($out -join ' ')"
    }
    return $code
}

function Get-SysmonBinary {
    $name = Get-SysmonBinaryName
    $dest = Join-Path $VindexDir $name
    $work = Join-Path $env:TEMP ('vindex-sysmon-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    try {
        $zip = Join-Path $work 'Sysmon.zip'
        if ($SysmonZip) {
            $zipSrc = $SysmonZip.Trim('"')
            if (-not (Test-Path -LiteralPath $zipSrc -PathType Leaf)) {
                throw "SYSMON_ZIP file not found: $zipSrc"
            }
            Write-Log "Using Sysmon package $zipSrc"
            Copy-Item -LiteralPath $zipSrc -Destination $zip
        } else {
            Write-Log "Downloading $SysmonUrl"
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $SysmonUrl -OutFile $zip -UseBasicParsing
        }
        Expand-Archive -LiteralPath $zip -DestinationPath $work -Force
        $exe = Join-Path $work $name
        $sep = [IO.Path]::DirectorySeparatorChar
        $workFull = [IO.Path]::GetFullPath($work).TrimEnd('\', '/') + $sep
        $exeFull = [IO.Path]::GetFullPath($exe)
        if (-not $exeFull.StartsWith($workFull, [StringComparison]::OrdinalIgnoreCase)) {
            throw "Resolved Sysmon binary path escapes temp directory: $exeFull"
        }
        if (-not (Test-Path -LiteralPath $exeFull -PathType Leaf)) {
            throw "$name not found in the Sysmon package."
        }
        Assert-MicrosoftSigned $exeFull
        Copy-Item -LiteralPath $exeFull -Destination $dest -Force
        Write-Log "Verified Microsoft signature on staged Sysinternals Sysmon binary $dest."
        return $dest
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Install-NativeSysmonIfPresent {
    # Prefer the Windows-native Sysmon optional feature on Windows 11 / Server 2025 when present.
    # Returns $true if native Sysmon was installed and configured; $false to fall back cleanly to
    # SysmonZip / signed Sysinternals download; throws (fail closed) on signature failure, install
    # failure or a pending-restart coexistence conflict.
    if (-not (Get-Command -Name 'Get-WindowsOptionalFeature' -ErrorAction SilentlyContinue)) {
        Write-Log 'Native Sysmon feature check unavailable (Get-WindowsOptionalFeature absent); falling back to Sysinternals Sysmon.'
        return $false
    }
    $feature = $null
    try {
        $feature = Get-WindowsOptionalFeature -Online -FeatureName $NativeSysmonFeatureName -ErrorAction Stop
    } catch {
        Write-Log "Native Sysmon optional feature not present on this OS ($($_.Exception.Message)); falling back to Sysinternals Sysmon."
        return $false
    }
    if (-not $feature) {
        Write-Log 'Native Sysmon optional feature not present on this OS; falling back to Sysinternals Sysmon.'
        return $false
    }

    $state = [string]$feature.State
    Write-Log "Detected Windows-native Sysmon optional feature (State=$state)."
    if ($state -in @('EnablePending', 'DisablePending')) {
        throw "Windows-native Sysmon optional feature is pending a system restart (State=$state); refusing to install standalone Sysmon."
    }

    $enabledFeatureHere = $false
    $restartNeeded = $false
    if ($state -in @('Disabled', 'DisabledWithPayloadRemoved')) {
        try {
            Write-Log "Enabling Windows-native Sysmon optional feature ($NativeSysmonFeatureName)..."
            $enableResult = Enable-WindowsOptionalFeature -Online -FeatureName $NativeSysmonFeatureName -NoRestart -ErrorAction Stop
            $enabledFeatureHere = $true
            if ($enableResult -and $enableResult.PSObject.Properties['RestartNeeded']) {
                $restartNeeded = [bool]$enableResult.RestartNeeded
            }
            Write-Log "Enabled Windows-native Sysmon optional feature (RestartNeeded=$restartNeeded)."
        } catch {
            Write-Log "Enabling Windows-native Sysmon optional feature failed ($($_.Exception.Message)); falling back to Sysinternals Sysmon."
            return $false
        }
    } elseif ($state -ne 'Enabled') {
        Write-Log "Unexpected Windows-native Sysmon feature state '$state'; falling back to Sysinternals Sysmon."
        return $false
    }

    $nativeBin = Find-NativeSysmonBinary
    if (-not $nativeBin) {
        if ($enabledFeatureHere) {
            try {
                Disable-WindowsOptionalFeature -Online -FeatureName $NativeSysmonFeatureName -NoRestart -ErrorAction Stop | Out-Null
                Write-Log "Native Sysmon binary not present after enable (RestartNeeded=$restartNeeded); reverted feature and falling back to Sysinternals Sysmon."
                return $false
            } catch {
                throw "Native Sysmon binary not present after enable (RestartNeeded=$restartNeeded) and feature rollback failed: $($_.Exception.Message)"
            }
        }
        Write-Log 'Native Sysmon optional feature is Enabled but binary not found under System32; falling back to Sysinternals Sysmon.'
        return $false
    }

    # Security invariant: ALWAYS verify Microsoft Authenticode signature before execution.
    # A signature failure on a System32 binary fails closed and never falls back.
    Invoke-SignedSysmon -Path $nativeBin -Arguments @('-accepteula', '-i', $Baseline) | Out-Null
    Initialize-RegistryKey $StateKey
    Set-ItemProperty -Path $StateKey -Name 'SysmonInstalledByVindex' -Value 1 -Type DWord
    Set-ItemProperty -Path $StateKey -Name 'SysmonInstallSource' -Value 'native'
    Set-ItemProperty -Path $StateKey -Name 'SysmonFeatureEnabledByVindex' -Value $(if ($enabledFeatureHere) { 1 } else { 0 }) -Type DWord
    Set-ItemProperty -Path $StateKey -Name 'SysmonBinary' -Value $nativeBin
    Write-Log "Installed Windows-native Sysmon ($nativeBin) with sysmon-baseline.xml."
    return $true
}

function Set-SysmonLogLimit {
    if (-not (Get-WinEvent -ListLog $SysmonChannel -ErrorAction SilentlyContinue)) { return }
    $bytes = [int64]$SysmonLogMaxMB * 1MB
    $wevtutil = Join-Path (Get-NativeSystem32Dir) 'wevtutil.exe'
    # /rt:false = overwrite the oldest events when full (circular); never clear the log.
    & $wevtutil sl $SysmonChannel "/ms:$bytes" '/rt:false' '/ab:false'
    if ($LASTEXITCODE -ne 0) { throw "wevtutil sl $SysmonChannel exit $LASTEXITCODE" }
    Write-Log "Sysmon event log capped at $SysmonLogMaxMB MB, overwriting oldest events."
}

function Enable-TaskSchedulerLog {
    $logInfo = Get-WinEvent -ListLog $TaskSchedulerChannel -ErrorAction SilentlyContinue
    if (-not $logInfo) {
        Write-Log "Event log $TaskSchedulerChannel not found; skipped."
        return
    }
    if ($logInfo.IsEnabled) {
        Write-Log "Event log $TaskSchedulerChannel already enabled; unchanged."
        return
    }
    $wevtutil = Join-Path (Get-NativeSystem32Dir) 'wevtutil.exe'
    & $wevtutil sl $TaskSchedulerChannel '/e:true'
    if ($LASTEXITCODE -ne 0) { throw "wevtutil sl $TaskSchedulerChannel /e:true exit $LASTEXITCODE" }
    Write-Log "Enabled event log $TaskSchedulerChannel."
}

function Register-SysmonArchivePurge {
    # Owner 2026-12-04: no Sysmon copy-on-delete; sysmon-baseline.xml has no ArchiveDirectory, so
    # every file under %SystemDrive%\viktrix-sysmon is retired data. [IO.File]::Delete is
    # required: Remove-Item fails with "Access to the path is denied" on archive copies whose
    # source ACL gives SYSTEM only ReadAndExecute (TrustedInstaller-owned DLL/SYS copies), and
    # the old -ErrorAction SilentlyContinue hid that (007 left 17,964 files / 10.1 GB).
    # The script body is a static single-quoted literal (no string interpolation) passed via
    # -EncodedCommand so Task Scheduler never re-parses quotes; legacy prune tasks are removed.
    $purge = @'
$d = Join-Path $env:SystemDrive 'viktrix-sysmon'
$logDir = Join-Path $env:ProgramData 'vindex-sysmon'
$log = Join-Path $logDir 'purge-archive.log'
$ok = 0; $bad = 0; [int64]$bytes = 0; $left = 0; $dirBad = 0; $enumErr = 0
$badSample = @()
function Write-PurgeLog([string]$text) {
    [IO.Directory]::CreateDirectory($logDir) | Out-Null
    [IO.File]::AppendAllText($log, $text + [Environment]::NewLine, [Text.Encoding]::Unicode)
}
if ([IO.Directory]::Exists($d)) {
    try {
        foreach ($f in [IO.Directory]::EnumerateFiles($d, '*', [IO.SearchOption]::AllDirectories)) {
            try {
                $len = ([IO.FileInfo]$f).Length
                [IO.File]::Delete($f)
                $ok++; $bytes += $len
            } catch {
                try {
                    [IO.File]::SetAttributes($f, [IO.FileAttributes]::Normal)
                    [IO.File]::Delete($f)
                    $ok++; $bytes += $len
                } catch {
                    $bad++
                    if ($badSample.Count -lt 10) {
                        $badSample += ('{0} :: {1}' -f $f, $_.Exception.GetBaseException().GetType().Name)
                    }
                }
            }
        }
    } catch {
        $enumErr++
        Write-PurgeLog ('{0:o} error=EnumerateFiles {1}' -f [DateTime]::UtcNow, $_.Exception.GetBaseException().Message)
    }
    try {
        $dirs = @([IO.Directory]::GetDirectories($d, '*', [IO.SearchOption]::AllDirectories))
    } catch {
        $enumErr++
        $dirs = @()
        Write-PurgeLog ('{0:o} error=GetDirectories {1}' -f [DateTime]::UtcNow, $_.Exception.GetBaseException().Message)
    }
    if ($dirs.Count -gt 1) {
        [Array]::Sort($dirs, [StringComparer]::Ordinal)
        [Array]::Reverse($dirs)
    }
    foreach ($sub in $dirs) { try { [IO.Directory]::Delete($sub) } catch { $dirBad++ } }
    try {
        $left = @([IO.Directory]::EnumerateFiles($d, '*', [IO.SearchOption]::AllDirectories)).Count
    } catch {
        $left = -1
        $enumErr++
        Write-PurgeLog ('{0:o} error=EnumerateRemaining {1}' -f [DateTime]::UtcNow, $_.Exception.GetBaseException().Message)
    }
}
$line = '{0:o} deleted={1} failed={2} freedMB={3} remaining={4} dirFailed={5} errors={6}' -f [DateTime]::UtcNow, $ok, $bad, [math]::Round($bytes/1MB), $left, $dirBad, $enumErr
if ($badSample.Count -gt 0) { $line += ' failedSample="' + ($badSample -join '; ') + '"' }
Write-PurgeLog $line
if ($bad -gt 0 -or $dirBad -gt 0 -or $enumErr -gt 0) { exit 1 }
'@
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($purge))
    $psExe = Join-Path (Get-NativeSystem32Dir) 'WindowsPowerShell\v1.0\powershell.exe'
    $action = New-ScheduledTaskAction -Execute $psExe `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded"
    # Daily, plus at startup: an endpoint that is off at 03:30 every day still gets purged.
    $triggers = @(
        (New-ScheduledTaskTrigger -Daily -At '03:30'),
        (New-ScheduledTaskTrigger -AtStartup)
    )
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable `
        -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Hours 1)
    foreach ($legacy in $LegacyPruneTasks) {
        Unregister-ScheduledTask -TaskName $legacy -Confirm:$false -ErrorAction SilentlyContinue
    }
    Register-ScheduledTask -TaskName $PurgeTask -Description 'Deletes the retired Sysmon FileDelete archive (Vindex agent).' `
        -Action $action -Trigger $triggers -Principal $principal -Settings $settings -Force | Out-Null
    Write-Log "Registered '$PurgeTask' (daily 03:30 + startup as SYSTEM; legacy prune tasks removed)."
}

# Advanced audit subcategories, by GUID ([MS-GPAC] 2.2.1.2). Want: 1 = success, 2 = failure, 3 = both.
# Filtering Platform Connection {0CCE9226-...} and Packet Drop {0CCE9225-...} are deliberately absent.
$AuditKey = Join-Path $StateKey 'AuditPolicy'
$ProcessCreationGuid = '{0CCE922B-69AE-11D9-BED3-505054503030}'
$AuditWanted = @(
    @{ Name = 'Process Creation'; Guid = $ProcessCreationGuid; Want = 1 },
    @{ Name = 'Other Object Access Events'; Guid = '{0CCE9227-69AE-11D9-BED3-505054503030}'; Want = 1 },
    @{ Name = 'Logon'; Guid = '{0CCE9215-69AE-11D9-BED3-505054503030}'; Want = 3 }
)
$CmdLineKey = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
$CmdLineValue = 'ProcessCreationIncludeCmdLine_Enabled'

function Invoke-Auditpol([string[]]$Arguments, [switch]$AllowFailure) {
    # Windows PowerShell 5.1 turns native stderr into a terminating error under 'Stop'.
    $ErrorActionPreference = 'Continue'
    $out = & (Join-Path (Get-NativeSystem32Dir) 'auditpol.exe') @Arguments 2>&1 | ForEach-Object { "$_" }
    if ($LASTEXITCODE -ne 0 -and -not $AllowFailure) {
        throw "auditpol $($Arguments -join ' ') exit ${LASTEXITCODE}: $($out -join ' ')"
    }
    return @($out)
}

function Get-AuditPolicyBits {
    # System audit policy as success(1)/failure(2) bits per subcategory GUID. The CSV that
    # auditpol /backup writes carries a numeric Setting Value, unlike the localized text of
    # auditpol /get. Rows whose Policy Target differs from the system row are per-user policy.
    $file = Join-Path $env:TEMP ('vindex-auditpol-' + [guid]::NewGuid().ToString('N') + '.csv')
    $header = 'Machine', 'Target', 'Subcategory', 'Guid', 'Inclusion', 'Exclusion', 'Value'
    $bits = @{}
    try {
        Invoke-Auditpol @('/backup', "/file:$file") | Out-Null
        $rows = @(Get-Content -LiteralPath $file | Select-Object -Skip 1 | Where-Object { $_ } |
            ConvertFrom-Csv -Header $header)
        foreach ($want in $AuditWanted) {
            $sys = Invoke-Auditpol @('/get', "/subcategory:$($want.Guid)", '/r') -AllowFailure |
                Where-Object { $_ -match [regex]::Escape($want.Guid) } |
                ConvertFrom-Csv -Header $header | Select-Object -First 1
            $row = $rows | Where-Object { $_.Guid -eq $want.Guid -and (-not $sys -or $_.Target -eq $sys.Target) } |
                Select-Object -First 1
            $value = 0
            if ($row -and [int]::TryParse([string]$row.Value, [ref]$value)) {
                # 1 success, 2 failure, 3 both; 0 or 4 mean no auditing.
                $bits[$want.Guid] = $value -band 3
            } else {
                Write-Log "Audit: no Setting Value for $($want.Name) in auditpol /backup (system row: '$(if ($sys) { $sys.Inclusion })')."
            }
        }
    } finally {
        Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue
    }
    return $bits
}

function Format-AuditBits([object]$Bits) {
    if ($null -eq $Bits) { return 'unknown' }
    switch ([int]$Bits) { 0 { 'none' } 1 { 'success' } 2 { 'failure' } 3 { 'success+failure' } default { 'unknown' } }
}

function Set-AuditBits([string]$Guid, [int]$Bits) {
    $s = if ($Bits -band 1) { 'enable' } else { 'disable' }
    $f = if ($Bits -band 2) { 'enable' } else { 'disable' }
    Invoke-Auditpol @('/set', "/subcategory:$Guid", "/success:$s", "/failure:$f") | Out-Null
}

function Get-CmdLineSetting {
    $item = Get-ItemProperty -Path $CmdLineKey -Name $CmdLineValue -ErrorAction SilentlyContinue
    if ($item) { return [int]$item.$CmdLineValue }
    return -1  # absent
}

function Restore-CmdLineSetting([int]$Prior) {
    # Puts back the command-line value found before Vindex set it to 1, only while it is still 1.
    if ((Get-CmdLineSetting) -ne 1) {
        Write-Log "Audit: $CmdLineValue changed since Vindex set it; left as is."
    } elseif ($Prior -lt 0) {
        Remove-ItemProperty -Path $CmdLineKey -Name $CmdLineValue -ErrorAction SilentlyContinue
        Write-Log "Audit: $CmdLineValue removed (it was absent before Vindex)."
    } else {
        Set-ItemProperty -Path $CmdLineKey -Name $CmdLineValue -Value $Prior -Type DWord
        Write-Log "Audit: $CmdLineValue restored to $Prior."
    }
}

function Remove-AuditRecord([object]$Stored, [string[]]$Names) {
    foreach ($name in $Names) {
        if ($Stored -and $Stored.PSObject.Properties[$name]) { Remove-ItemProperty -Path $AuditKey -Name $name }
    }
}

function Release-ProcessCreation([object]$Stored, [hashtable]$Now, [string]$SysmonName) {
    # Sysmon is running, so Vindex no longer wants 4688. If an earlier revision turned it on, put
    # back the value found before, but only while the current value is readable and still what
    # Vindex applied. The record is removed in every case: kept, a 4688 setting that an
    # administrator makes later would match it, and a later run or uninstall would undo it.
    if (-not ($Stored -and $Stored.PSObject.Properties[$ProcessCreationGuid])) { return }
    $appliedName = $ProcessCreationGuid + '.Applied'
    $prior = [int]$Stored.($ProcessCreationGuid)
    $applied = if ($Stored.PSObject.Properties[$appliedName]) { [int]$Stored.($appliedName) } else { -1 }
    $restored = $false
    if (-not $Now.ContainsKey($ProcessCreationGuid)) {
        Write-Log "Audit: Process Creation current value unreadable; left as is (Vindex had set $(Format-AuditBits $applied))."
    } elseif ([int]$Now[$ProcessCreationGuid] -ne $applied) {
        Write-Log "Audit: Process Creation is now $(Format-AuditBits $Now[$ProcessCreationGuid]), not what Vindex set ($(Format-AuditBits $applied)); left as is."
    } else {
        Set-AuditBits $ProcessCreationGuid $prior
        $restored = $true
        Write-Log "Audit: Process Creation $(Format-AuditBits $applied) -> $(Format-AuditBits $prior) (Sysmon $SysmonName running; an earlier Vindex revision had enabled it)."
    }
    Remove-AuditRecord $Stored @($ProcessCreationGuid, $appliedName)
    Write-Log 'Audit: Vindex record for Process Creation removed.'
    # The command line belongs to 4688: put it back only together with Process Creation. When
    # Process Creation was left as is, its record stays for uninstall.
    if ($restored -and $Stored.PSObject.Properties[$CmdLineValue]) {
        Restore-CmdLineSetting ([int]$Stored.($CmdLineValue))
        Remove-AuditRecord $Stored @($CmdLineValue)
    }
}

function Install-AuditPolicy([bool]$SysmonActive) {
    if ($AuditPolicy -eq 'skip') {
        $stored = Get-ItemProperty -Path $AuditKey -ErrorAction SilentlyContinue
        if ($stored -and $stored.PSObject.Properties[$ProcessCreationGuid]) {
            Write-Log 'AUDIT_POLICY=skip: Process Creation (4688) was enabled by an earlier Vindex revision and is not restored.'
        }
        Write-Log 'AUDIT_POLICY=skip: audit policy not touched.'
        return
    }
    Initialize-RegistryKey $AuditKey
    # Read every subcategory, Process Creation included, so a release can compare its current value.
    $before = Get-AuditPolicyBits
    $manage = $AuditWanted
    $sysmonName = ''
    if ($SysmonActive) {
        $sysmonName = [string](Get-SysmonService).Name
        Release-ProcessCreation (Get-ItemProperty -Path $AuditKey -ErrorAction SilentlyContinue) $before $sysmonName
        $manage = @($AuditWanted | Where-Object { $_.Guid -ne $ProcessCreationGuid })
        Write-Log "Audit: Process Creation (4688) not enabled; Sysmon $sysmonName is running and records process creation (event 1)."
    }
    $stored = Get-ItemProperty -Path $AuditKey -ErrorAction SilentlyContinue
    foreach ($want in $manage) {
        if (-not $before.ContainsKey($want.Guid)) {
            # Unknown prior state: turn the bits on, but record nothing, so uninstall never guesses.
            Write-Log "Audit: $($want.Name) prior state unreadable; enabling without recording it."
            $setArgs = @('/set', "/subcategory:$($want.Guid)", '/success:enable')
            if ($want.Want -band 2) { $setArgs += '/failure:enable' }
            Invoke-Auditpol $setArgs | Out-Null
            continue
        }
        $old = [int]$before[$want.Guid]
        $new = $old -bor $want.Want
        if ($new -eq $old) {
            Write-Log "Audit: $($want.Name) already $(Format-AuditBits $old); unchanged."
            continue
        }
        Set-AuditBits $want.Guid $new
        # Keep the value found before the FIRST change; a later upgrade must not overwrite it.
        if (-not ($stored -and $stored.PSObject.Properties[$want.Guid])) {
            Set-ItemProperty -Path $AuditKey -Name $want.Guid -Value $old -Type DWord
        }
        Set-ItemProperty -Path $AuditKey -Name ($want.Guid + '.Applied') -Value $new -Type DWord
        Write-Log "Audit: $($want.Name) $(Format-AuditBits $old) -> $(Format-AuditBits $new)."
    }
    if (-not $SysmonActive) {
        $cmd = Get-CmdLineSetting
        if ($cmd -eq 1) {
            Write-Log "Audit: $CmdLineValue already 1; unchanged."
        } else {
            Initialize-RegistryKey $CmdLineKey
            Set-ItemProperty -Path $CmdLineKey -Name $CmdLineValue -Value 1 -Type DWord
            if (-not ($stored -and $stored.PSObject.Properties[$CmdLineValue])) {
                Set-ItemProperty -Path $AuditKey -Name $CmdLineValue -Value $cmd -Type DWord
            }
            Write-Log "Audit: $CmdLineValue $(if ($cmd -lt 0) { 'absent' } else { $cmd }) -> 1."
        }
    }
    $after = Get-AuditPolicyBits
    $summary = ($AuditWanted | ForEach-Object {
            $note = if ($SysmonActive -and $_.Guid -eq $ProcessCreationGuid) { " (not managed: Sysmon $sysmonName running)" } else { '' }
            '{0}: {1} -> {2}{3}' -f $_.Name, (Format-AuditBits $before[$_.Guid]), (Format-AuditBits $after[$_.Guid]), $note
        }) -join '; '
    Write-Log "Audit policy before/after: $summary"
}

function Restore-AuditPolicy {
    # Puts back only what this installer changed, and only while the setting is readable and still
    # holds the value the installer applied (a GPO or an administrator may have changed it since).
    $stored = Get-ItemProperty -Path $AuditKey -ErrorAction SilentlyContinue
    if (-not $stored) { Write-Log 'Audit: no audit change recorded by Vindex; audit policy left as is.'; return }
    $now = Get-AuditPolicyBits
    foreach ($want in $AuditWanted) {
        if (-not $stored.PSObject.Properties[$want.Guid]) { continue }
        $prior = [int]$stored.($want.Guid)
        $applied = if ($stored.PSObject.Properties[$want.Guid + '.Applied']) { [int]$stored.($want.Guid + '.Applied') } else { -1 }
        if (-not $now.ContainsKey($want.Guid)) {
            Write-Log "Audit: $($want.Name) current value unreadable; left as is."
            continue
        }
        if ([int]$now[$want.Guid] -ne $applied) {
            Write-Log "Audit: $($want.Name) is now $(Format-AuditBits $now[$want.Guid]), not what Vindex set; left as is."
            continue
        }
        Set-AuditBits $want.Guid $prior
        Write-Log "Audit: $($want.Name) restored to $(Format-AuditBits $prior)."
    }
    if ($stored.PSObject.Properties[$CmdLineValue]) { Restore-CmdLineSetting ([int]$stored.$CmdLineValue) }
}

function Get-BaselineSha256 {
    if (-not (Test-Path -LiteralPath $Baseline -PathType Leaf)) { return '' }
    return (Get-FileHash -LiteralPath $Baseline -Algorithm SHA256).Hash.ToLowerInvariant()
}

function Write-VindexManifest {
    $manifestPath = Join-Path $VindexDir 'manifest.json'
    $baseVer = ''
    $verJson = Join-Path $InstallDir 'VERSION.json'
    if (Test-Path -LiteralPath $verJson -PathType Leaf) {
        $raw = Get-Content -LiteralPath $verJson -Raw -ErrorAction SilentlyContinue
        if ($raw -and $raw -match '[''"]version[''"]\s*:\s*[''"]([^''"]+)[''"]') {
            $baseVer = $Matches[1]
        }
    }
    $state = Get-ItemProperty -Path $StateKey -ErrorAction SilentlyContinue
    $owned = [bool]($state -and $state.PSObject.Properties['SysmonInstalledByVindex'] -and [int]$state.SysmonInstalledByVindex -eq 1)
    $obj = [ordered]@{
        schema                     = 'vindex-agent-manifest/1'
        msi_product_version        = $ProductVersion
        base_version               = $baseVer
        sysmon_baseline_sha256     = (Get-BaselineSha256)
        sysmon_installed_by_vindex = $owned
        installed_at_utc           = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }
    $json = ($obj | ConvertTo-Json -Depth 4) + [Environment]::NewLine
    $tmp = "$manifestPath.tmp"
    [IO.File]::WriteAllText($tmp, $json, (New-Object System.Text.UTF8Encoding($false)))
    Move-Item -LiteralPath $tmp -Destination $manifestPath -Force
    Write-Log "Wrote $manifestPath (msi_product_version=$ProductVersion, base_version=$baseVer, sysmon_owned=$owned)."
}

function Install-Sysmon {
    if ($Sysmon -eq 'skip') { Write-Log 'SYSMON=skip: Sysmon not touched.'; return }
    if (-not (Test-Path -LiteralPath $Baseline -PathType Leaf)) { throw "Sysmon baseline missing: $Baseline" }
    $baselineSha = Get-BaselineSha256
    $svc = Get-SysmonService
    if ($svc) {
        $state = Get-ItemProperty -Path $StateKey -ErrorAction SilentlyContinue
        $vindexOwned = [bool]($state -and $state.PSObject.Properties['SysmonInstalledByVindex'] -and [int]$state.SysmonInstalledByVindex -eq 1)
        $priorSha = if ($state -and $state.PSObject.Properties['SysmonBaselineSha256']) { [string]$state.SysmonBaselineSha256 } else { '' }
        $shouldUpdate = ($SysmonConfig -eq 'replace') -or ($SysmonConfig -eq 'auto' -and $vindexOwned -and $priorSha -ne $baselineSha)
        if ($shouldUpdate) {
            $bin = Resolve-InstalledSysmonBinary $svc
            if (-not $bin) { $bin = Get-SysmonBinary }
            Invoke-SignedSysmon -Path $bin -Arguments @('-c', $Baseline) | Out-Null
            Initialize-RegistryKey $StateKey
            Set-ItemProperty -Path $StateKey -Name 'SysmonBaselineSha256' -Value $baselineSha
            Write-Log "Existing Sysmon ($($svc.Name), $bin) updated to sysmon-baseline.xml (SYSMON_CONFIG=$SysmonConfig, sha256=$baselineSha)."
        } elseif ($SysmonConfig -eq 'auto' -and $vindexOwned) {
            Write-Log "Vindex-owned Sysmon ($($svc.Name)) baseline already matches sha256=$baselineSha; skipped -c."
        } else {
            Write-Log "Sysmon already installed ($($svc.Name)); its config is left as is (SYSMON_CONFIG=$SysmonConfig, vindexOwned=$vindexOwned)."
        }
    } else {
        if (-not (Install-NativeSysmonIfPresent)) {
            $bin = Get-SysmonBinary
            Invoke-SignedSysmon -Path $bin -Arguments @('-accepteula', '-i', $Baseline) | Out-Null
            Initialize-RegistryKey $StateKey
            Set-ItemProperty -Path $StateKey -Name 'SysmonInstalledByVindex' -Value 1 -Type DWord
            Set-ItemProperty -Path $StateKey -Name 'SysmonInstallSource' -Value 'sysinternals'
            Set-ItemProperty -Path $StateKey -Name 'SysmonBinary' -Value $bin
            Write-Log "Installed Sysmon ($([IO.Path]::GetFileName($bin))) with sysmon-baseline.xml."
        }
        Initialize-RegistryKey $StateKey
        Set-ItemProperty -Path $StateKey -Name 'SysmonBaselineSha256' -Value $baselineSha
    }
    Set-SysmonLogLimit
    Register-SysmonArchivePurge
}

function Uninstall-Vindex {
    try { Restore-AuditPolicy } catch { Write-Log "ERROR: audit policy restore: $($_.Exception.Message)" }
    foreach ($taskName in (@($PurgeTask) + $LegacyPruneTasks)) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    }
    Write-Log "Removed '$PurgeTask' (and any legacy prune tasks)."
    $state = Get-ItemProperty -Path $StateKey -ErrorAction SilentlyContinue
    if ($state -and $state.PSObject.Properties['SysmonInstalledByVindex'] -and $state.SysmonInstalledByVindex -eq 1) {
        $svc = Get-SysmonService
        if ($svc) {
            $bin = Resolve-InstalledSysmonBinary $svc
            if (-not $bin -and $state.PSObject.Properties['SysmonBinary']) { $bin = [string]$state.SysmonBinary }
            if ($bin -and (Test-Path -LiteralPath $bin -PathType Leaf)) {
                try {
                    $code = Invoke-SignedSysmon -Path $bin -Arguments @('-u', 'force') -AllowNonZero
                    Write-Log "Uninstalled Sysmon ($bin, exit $code)."
                } catch {
                    Write-Log "ERROR: refused or failed to uninstall Sysmon ($bin): $($_.Exception.Message)"
                }
            }
        }
        if ($state.PSObject.Properties['SysmonFeatureEnabledByVindex'] -and $state.SysmonFeatureEnabledByVindex -eq 1) {
            if (-not (Get-SysmonService) -and (Get-Command -Name 'Disable-WindowsOptionalFeature' -ErrorAction SilentlyContinue)) {
                try {
                    Disable-WindowsOptionalFeature -Online -FeatureName $NativeSysmonFeatureName -NoRestart -ErrorAction Stop | Out-Null
                    Write-Log "Disabled Windows-native Sysmon optional feature ($NativeSysmonFeatureName)."
                } catch {
                    Write-Log "ERROR: disable native Sysmon feature: $($_.Exception.Message)"
                }
            }
        }
    } else {
        Write-Log 'Sysmon was not installed by Vindex; left in place.'
    }
    Remove-Item -Path $StateKey -Recurse -Force -ErrorAction SilentlyContinue
}

try {
    Write-Log "vindex-endpoint-setup $Mode (SYSMON=$Sysmon, SYSMON_CONFIG=$SysmonConfig, AUDIT_POLICY=$AuditPolicy)"
    if ($Mode -eq 'install') {
        # Sysmon first: the audit step decides Process Creation from whether Sysmon is running.
        # Its error is kept so SYSMON=required still fails the install after the audit step ran.
        $sysmonError = $null
        try { Install-Sysmon } catch { $sysmonError = $_ }
        try { Enable-TaskSchedulerLog } catch { Write-Log "ERROR: TaskScheduler event log: $($_.Exception.Message) (agent install continues)." }
        try { Install-AuditPolicy -SysmonActive (Test-SysmonActive) } catch { Write-Log "ERROR: audit policy: $($_.Exception.Message) (agent install continues)." }
        try { Write-VindexManifest } catch { Write-Log "ERROR: vindex manifest: $($_.Exception.Message) (agent install continues)." }
        if ($sysmonError) { throw $sysmonError }
    } else { Uninstall-Vindex }
    exit 0
} catch {
    Write-Log "ERROR: $($_.Exception.Message)"
    if ($Mode -eq 'install' -and $Sysmon -eq 'required') { exit 1 }
    # Agent telemetry still flows without Sysmon; the console shows the endpoint as missing it.
    Write-Log 'Continuing without Sysmon (set SYSMON=required to fail the install instead).'
    exit 0
}
