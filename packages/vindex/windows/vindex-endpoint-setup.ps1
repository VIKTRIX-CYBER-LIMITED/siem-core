#Requires -Version 5.1
<#
.SYNOPSIS
  Vindex agent MSI post-install step: Windows audit policy, Sysmon, its log limits and the
  archive prune task.

.DESCRIPTION
  Run by the MSI as SYSTEM (deferred, no impersonation) on install, upgrade and uninstall.
  Logic follows soc-ai-triage deploy/windows/endpoint/Install-ViktrixEndpoint.ps1:

  - Sysmon absent: obtain Microsoft Sysmon (SysmonZip, else download from Sysinternals), check
    its Microsoft Authenticode signature and install it with sysmon-baseline.xml.
  - Sysmon present: leave the customer's config alone unless SysmonConfig is 'replace'.
  - Cap Microsoft-Windows-Sysmon/Operational at SysmonLogMaxMB and let it overwrite old events.
    The log is never cleared: clearing writes "audit log cleared" events, which the SOC treats
    as defence evasion (T1070.001).
  - Register the daily SYSTEM task 'Vindex Sysmon archive prune'. Sysmon has no quota for its
    FileDelete archive (C:\viktrix-sysmon); a full archive filled endpoint disks (#729, spec 843).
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
  - Uninstall removes the task, removes Sysmon only if this installer installed it, and puts back
    any audit setting this installer changed.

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
    # keep (default) leaves an existing Sysmon config; replace applies sysmon-baseline.xml.
    [string]$SysmonConfig = 'keep',
    # Local path or UNC path to Sysmon.zip for offline installs.
    [string]$SysmonZip = '',
    [int]$SysmonArchiveRetentionDays = 14,
    [int]$SysmonArchiveMaxSizeMB = 2048,
    [int]$SysmonLogMaxMB = 256,
    # apply (default) turns on the audit subcategories above; skip leaves audit policy alone, with
    # no enable and no restore (for example when a domain GPO manages advanced audit policy).
    [string]$AuditPolicy = 'apply'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# The MSI passes "[APPLICATIONFOLDER]." so the quoted argument never ends in a backslash.
$InstallDir = [IO.Path]::GetFullPath($InstallDir.Trim('"')).TrimEnd('\')
$VindexDir = Join-Path $InstallDir 'vindex'
$LogPath = Join-Path $VindexDir 'setup.log'
$Baseline = Join-Path $VindexDir 'sysmon-baseline.xml'
$StateKey = 'HKLM:\SOFTWARE\Viktrix\Vindex'
$SysmonUrl = 'https://download.sysinternals.com/files/Sysmon.zip'
$SysmonChannel = 'Microsoft-Windows-Sysmon/Operational'
# The baseline's <ArchiveDirectory>: a folder on the system drive.
$SysmonArchiveDirName = 'viktrix-sysmon'
$PruneTask = 'Vindex Sysmon archive prune'

if ([string]::IsNullOrWhiteSpace($Sysmon)) { $Sysmon = 'install' }
if ([string]::IsNullOrWhiteSpace($SysmonConfig)) { $SysmonConfig = 'keep' }
if ([string]::IsNullOrWhiteSpace($AuditPolicy)) { $AuditPolicy = 'apply' }
$Sysmon = $Sysmon.ToLowerInvariant()
$SysmonConfig = $SysmonConfig.ToLowerInvariant()
$AuditPolicy = $AuditPolicy.ToLowerInvariant()
if ($Sysmon -notin @('install', 'required', 'skip')) { throw "SYSMON must be install, required or skip (got '$Sysmon')." }
if ($SysmonConfig -notin @('keep', 'replace')) { throw "SYSMON_CONFIG must be keep or replace (got '$SysmonConfig')." }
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

function Get-SysmonService {
    # Sysmon installs as Sysmon or Sysmon64 (Sysmon64a on ARM64); the driver is SysmonDrv.
    return Get-Service -Name 'Sysmon', 'Sysmon64', 'Sysmon64a' -ErrorAction SilentlyContinue |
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

function Assert-MicrosoftSigned([string]$Path) {
    $sig = Get-AuthenticodeSignature -LiteralPath $Path
    if ($sig.Status -ne 'Valid' -or $sig.SignerCertificate.Subject -notmatch 'O=Microsoft Corporation') {
        throw "Sysmon binary $Path is not validly signed by Microsoft ($($sig.Status))."
    }
}

function Get-SysmonBinary {
    $name = Get-SysmonBinaryName
    $dest = Join-Path $VindexDir $name
    $work = Join-Path $env:TEMP ('vindex-sysmon-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Force -Path $work | Out-Null
    try {
        $zip = Join-Path $work 'Sysmon.zip'
        if ($SysmonZip) {
            Write-Log "Using Sysmon package $SysmonZip"
            Copy-Item -LiteralPath $SysmonZip.Trim('"') -Destination $zip
        } else {
            Write-Log "Downloading $SysmonUrl"
            [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
            Invoke-WebRequest -Uri $SysmonUrl -OutFile $zip -UseBasicParsing
        }
        Expand-Archive -LiteralPath $zip -DestinationPath $work -Force
        $exe = Join-Path $work $name
        if (-not (Test-Path -LiteralPath $exe)) { throw "$name not found in the Sysmon package." }
        Assert-MicrosoftSigned $exe
        Copy-Item -LiteralPath $exe -Destination $dest -Force
        return $dest
    } finally {
        Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Set-SysmonLogLimit {
    if (-not (Get-WinEvent -ListLog $SysmonChannel -ErrorAction SilentlyContinue)) { return }
    $bytes = [int64]$SysmonLogMaxMB * 1MB
    # /rt:false = overwrite the oldest events when full (circular); never clear the log.
    & wevtutil.exe sl $SysmonChannel /ms:$bytes /rt:false /ab:false
    if ($LASTEXITCODE -ne 0) { throw "wevtutil sl exit $LASTEXITCODE" }
    Write-Log "Sysmon event log capped at $SysmonLogMaxMB MB, overwriting oldest events."
}

function Register-SysmonArchivePrune {
    # Same prune as Install-ViktrixEndpoint.ps1 (spec 781 age prune, spec 843 size cap). The
    # archive folder is SYSTEM-ACL'd, so only SYSTEM can prune it; the command is encoded to
    # avoid quoting through the task scheduler; re-registering is idempotent.
    $prune = ('$d = Join-Path $env:SystemDrive ''{0}''; if (Test-Path -LiteralPath $d) {{ ' +
        'Get-ChildItem -LiteralPath $d -File -Recurse -Force -ErrorAction SilentlyContinue | ' +
        'Where-Object {{ $_.LastWriteTimeUtc -lt [DateTime]::UtcNow.AddDays(-{1}) }} | ' +
        'Remove-Item -Force -ErrorAction SilentlyContinue; ' +
        '$cap = [int64]{2} * 1MB; ' +
        '$files = @(Get-ChildItem -LiteralPath $d -File -Recurse -Force -ErrorAction SilentlyContinue | ' +
        'Sort-Object LastWriteTimeUtc); ' +
        '$total = [int64](($files | Measure-Object -Property Length -Sum).Sum); ' +
        'foreach ($f in $files) {{ if ($total -le $cap) {{ break }}; ' +
        'Remove-Item -LiteralPath $f.FullName -Force -ErrorAction SilentlyContinue; ' +
        'if (-not (Test-Path -LiteralPath $f.FullName)) {{ $total -= $f.Length }} }} }}')
    $prune = $prune -f $SysmonArchiveDirName, $SysmonArchiveRetentionDays, $SysmonArchiveMaxSizeMB
    $encoded = [Convert]::ToBase64String([System.Text.Encoding]::Unicode.GetBytes($prune))
    $action = New-ScheduledTaskAction -Execute 'powershell.exe' `
        -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand $encoded"
    # Daily, plus at startup: an endpoint that is off at 03:30 every day still gets pruned.
    $triggers = @(
        (New-ScheduledTaskTrigger -Daily -At '03:30'),
        (New-ScheduledTaskTrigger -AtStartup)
    )
    $principal = New-ScheduledTaskPrincipal -UserId 'NT AUTHORITY\SYSTEM' -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 1)
    Register-ScheduledTask -TaskName $PruneTask -Description 'Keeps the Sysmon FileDelete archive within its age and size limits (Vindex agent).' `
        -Action $action -Trigger $triggers -Principal $principal -Settings $settings -Force | Out-Null
    Write-Log "Registered '$PruneTask' (keep $SysmonArchiveRetentionDays days, cap $SysmonArchiveMaxSizeMB MB)."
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
    $out = & (Join-Path $env:windir 'System32\auditpol.exe') @Arguments 2>&1 | ForEach-Object { "$_" }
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

function Install-Sysmon {
    if ($Sysmon -eq 'skip') { Write-Log 'SYSMON=skip: Sysmon not touched.'; return }
    if (-not (Test-Path -LiteralPath $Baseline)) { throw "Sysmon baseline missing: $Baseline" }
    $svc = Get-SysmonService
    if ($svc) {
        if ($SysmonConfig -eq 'replace') {
            $bin = Join-Path $env:windir ($svc.Name + '.exe')
            if (-not (Test-Path -LiteralPath $bin)) { $bin = Get-SysmonBinary }
            & $bin -c $Baseline | Out-Null
            if ($LASTEXITCODE -ne 0) { throw "Sysmon config replace exit $LASTEXITCODE" }
            Write-Log "Existing Sysmon ($($svc.Name)) now uses sysmon-baseline.xml."
        } else {
            Write-Log "Sysmon already installed ($($svc.Name)); its config is left as is (SYSMON_CONFIG=keep)."
        }
    } else {
        $bin = Get-SysmonBinary
        & $bin -accepteula -i $Baseline | Out-Null
        if ($LASTEXITCODE -ne 0) { throw "Sysmon install exit $LASTEXITCODE" }
        Initialize-RegistryKey $StateKey
        Set-ItemProperty -Path $StateKey -Name 'SysmonInstalledByVindex' -Value 1 -Type DWord
        Set-ItemProperty -Path $StateKey -Name 'SysmonBinary' -Value $bin
        Write-Log "Installed Sysmon ($([IO.Path]::GetFileName($bin))) with sysmon-baseline.xml."
    }
    Set-SysmonLogLimit
    Register-SysmonArchivePrune
}

function Uninstall-Vindex {
    try { Restore-AuditPolicy } catch { Write-Log "ERROR: audit policy restore: $($_.Exception.Message)" }
    Unregister-ScheduledTask -TaskName $PruneTask -Confirm:$false -ErrorAction SilentlyContinue
    Write-Log "Removed '$PruneTask'."
    $state = Get-ItemProperty -Path $StateKey -ErrorAction SilentlyContinue
    if ($state -and $state.PSObject.Properties['SysmonInstalledByVindex'] -and $state.SysmonInstalledByVindex -eq 1) {
        $svc = Get-SysmonService
        if ($svc) {
            $bin = Join-Path $env:windir ($svc.Name + '.exe')
            if (-not (Test-Path -LiteralPath $bin)) { $bin = [string]$state.SysmonBinary }
            if ($bin -and (Test-Path -LiteralPath $bin)) {
                & $bin -u force | Out-Null
                Write-Log "Uninstalled Sysmon (exit $LASTEXITCODE)."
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
        try { Install-AuditPolicy -SysmonActive (Test-SysmonActive) } catch { Write-Log "ERROR: audit policy: $($_.Exception.Message) (agent install continues)." }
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
