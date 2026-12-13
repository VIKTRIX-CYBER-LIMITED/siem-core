#Requires -Version 5.1
# Vindex / Wazuh Windows Agent WPK upgrade script with N-1 MSI rollback,
# 90-second post-commit health verification (connected + VindexSvc + Sysmon + manifest),
# ratchet-forward Authenticode verification, and HKDF-SHA256 authenticated receipts.
# Copyright (C) 2015, Wazuh Inc.; Vindex rollback/verification extensions Copyright (C) Viktrix Cyber Limited.

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$VindexUpgradeCodeCompressed = '75CA594FEDB7B4C4298DBD4EA0A95A0A'
$VindexOrgRdnPattern = '(^|,\s*)O=Viktrix Cyber Limited(,|$)'
$HealthTimeoutSeconds = 90
$RollbackReconnectSeconds = 60
$ServiceStopDrainSeconds = 15
$LogFile = '.\upgrade\upgrade.log'
$LockFile = '.\upgrade\upgrade_in_progress'
$ResultFile = '.\upgrade\upgrade_result'
$RollbackDir = '.\vindex\rollback'
$RollbackMsi = '.\vindex\rollback\last-good.msi'
$RollbackMeta = '.\vindex\rollback\last-good.json'
$ManifestPath = '.\vindex\manifest.json'
$StateFilePath = '.\wazuh-agent.state'
$ActiveRespLog = '.\active-response\active-responses.log'
$SysmonServiceNames = @('Sysmon', 'Sysmon64', 'Sysmon64a')

function Write-UpgradeLog([string]$Message) {
    $line = '{0} - {1}' -f (Get-Date).ToUniversalTime().ToString('u'), $Message
    try {
        [IO.Directory]::CreateDirectory('.\upgrade') | Out-Null
        [IO.File]::AppendAllText($LogFile, $line + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
    } catch { }
}

function Write-UpgradeResult([string]$Code) {
    [IO.Directory]::CreateDirectory('.\upgrade') | Out-Null
    [IO.File]::WriteAllText($ResultFile, $Code + [Environment]::NewLine, [System.Text.Encoding]::ASCII)
}

function Test-IsReparsePoint([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path)) { return $false }
    $attr = (Get-Item -LiteralPath $Path -Force -ErrorAction SilentlyContinue).Attributes
    if ($null -eq $attr) { return $false }
    return [bool](($attr -band [IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Open-Hklm64 {
    return [Microsoft.Win32.RegistryKey]::OpenBaseKey(
        [Microsoft.Win32.RegistryHive]::LocalMachine,
        [Microsoft.Win32.RegistryView]::Registry64
    )
}

function Get-VindexInstallDir {
    $views = @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)
    $subkeys = @(
        @{ Sub = 'SOFTWARE\Viktrix Cyber Limited\Vindex Agent'; Val = 'WazuhInstallDir' },
        @{ Sub = 'SOFTWARE\Wazuh, Inc.\Wazuh Agent'; Val = 'WazuhInstallDir' },
        @{ Sub = 'SOFTWARE\Wazuh\Wazuh Agent'; Val = 'WazuhInstallDir' },
        @{ Sub = 'SOFTWARE\ossec'; Val = 'Install_Dir' }
    )
    foreach ($view in $views) {
        $base = $null
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
            foreach ($entry in $subkeys) {
                $k = $null
                try {
                    $k = $base.OpenSubKey($entry.Sub)
                    if ($null -ne $k) {
                        $val = $k.GetValue($entry.Val)
                        if ($null -ne $val -and -not [string]::IsNullOrWhiteSpace([string]$val)) {
                            Write-UpgradeLog "Found installation dir in HKLM\$($entry.Sub) ($view): $val"
                            return ([string]$val).TrimEnd('\')
                        }
                    }
                } finally {
                    if ($null -ne $k) { $k.Close() }
                }
            }
        } catch { } finally {
            if ($null -ne $base) { $base.Close() }
        }
    }
    $fallback = (Get-Location).Path.TrimEnd('\')
    Write-UpgradeLog "Installation dir not found in registry; using current directory: $fallback"
    return $fallback
}

function Get-BaseAgentVersion {
    if (Test-Path -LiteralPath '.\VERSION.json' -PathType Leaf) {
        $raw = Get-Content -LiteralPath '.\VERSION.json' -Raw -ErrorAction SilentlyContinue
        if ($raw -and $raw -match '[''"]version[''"]\s*:\s*[''"]([^''"]+)[''"]') {
            return $Matches[1]
        }
    }
    if (Test-Path -LiteralPath '.\VERSION' -PathType Leaf) {
        $raw = (Get-Content -LiteralPath '.\VERSION' -Raw -ErrorAction SilentlyContinue)
        if ($raw) { return ($raw.Trim() -replace '^v', '') }
    }
    return ''
}

function Get-InstalledManifestVersion {
    if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) { return $null }
    try {
        $m = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
        if ($m -and $m.PSObject.Properties['msi_product_version']) {
            return [string]$m.msi_product_version
        }
    } catch { }
    return $null
}

function Get-InstalledProductInfo {
    $base = $null
    try {
        $base = Open-Hklm64
        $ucPath = "SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UpgradeCodes\$VindexUpgradeCodeCompressed"
        $ucKey = $base.OpenSubKey($ucPath)
        $prodIds = @()
        if ($null -ne $ucKey) {
            try { $prodIds = @($ucKey.GetValueNames()) } finally { $ucKey.Close() }
        }
        foreach ($pidKey in $prodIds) {
            $ipPath = "SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products\$pidKey\InstallProperties"
            $ip = $base.OpenSubKey($ipPath)
            if ($null -ne $ip) {
                try {
                    return @{
                        ProductKey     = $pidKey
                        DisplayName    = [string]$ip.GetValue('DisplayName')
                        DisplayVersion = [string]$ip.GetValue('DisplayVersion')
                        LocalPackage   = [string]$ip.GetValue('LocalPackage')
                    }
                } finally { $ip.Close() }
            }
        }
        $productsRoot = $base.OpenSubKey('SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products')
        if ($null -ne $productsRoot) {
            try {
                foreach ($sub in $productsRoot.GetSubKeyNames()) {
                    $ip = $productsRoot.OpenSubKey("$sub\InstallProperties")
                    if ($null -eq $ip) { continue }
                    try {
                        $dn = [string]$ip.GetValue('DisplayName')
                        if ($dn -eq 'Vindex Agent' -or $dn -eq 'Wazuh Agent') {
                            return @{
                                ProductKey     = $sub
                                DisplayName    = $dn
                                DisplayVersion = [string]$ip.GetValue('DisplayVersion')
                                LocalPackage   = [string]$ip.GetValue('LocalPackage')
                            }
                        }
                    } finally { $ip.Close() }
                }
            } finally { $productsRoot.Close() }
        }
    } catch {
        Write-UpgradeLog "Failed to inspect installed MSI product metadata: $($_.Exception.Message)"
    } finally {
        if ($null -ne $base) { $base.Close() }
    }
    return $null
}

function Test-SysmonInstalledByVindex {
    $base = $null
    try {
        $base = Open-Hklm64
        $k = $base.OpenSubKey('SOFTWARE\Viktrix\Vindex')
        if ($null -ne $k) {
            try {
                $val = $k.GetValue('SysmonInstalledByVindex')
                return ($null -ne $val -and [int]$val -eq 1)
            } finally { $k.Close() }
        }
    } catch { } finally {
        if ($null -ne $base) { $base.Close() }
    }
    return $false
}

function Test-SysmonServiceRunning {
    $svc = Get-Service -Name $SysmonServiceNames -ErrorAction SilentlyContinue | Select-Object -First 1
    return [bool]($null -ne $svc -and [string]$svc.Status -eq 'Running')
}

function Get-AgentServiceName {
    if (Get-Service -Name 'VindexSvc' -ErrorAction SilentlyContinue) { return 'VindexSvc' }
    if (Get-Service -Name 'WazuhSvc' -ErrorAction SilentlyContinue) { return 'WazuhSvc' }
    return 'VindexSvc'
}

function Get-AgentProcess {
    $p = Get-Process -Name 'vindex-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $p -and (Get-AgentServiceName) -eq 'WazuhSvc') {
        $p = Get-Process -Name 'wazuh-agent' -ErrorAction SilentlyContinue | Select-Object -First 1
    }
    return $p
}

function Get-UpgradeMsiItem {
    $msi = Get-Item -Path '.\vindex-agent*.msi' -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $msi) {
        $msi = Get-Item -Path '.\wazuh-agent*.msi' -ErrorAction SilentlyContinue | Select-Object -First 1
    }
    return $msi
}

function Get-MsiProductVersionCom([string]$MsiFullPath) {
    $wi = $null; $db = $null; $view = $null; $rec = $null
    try {
        $wi = New-Object -ComObject WindowsInstaller.Installer
        $db = $wi.GetType().InvokeMember('OpenDatabase', 'InvokeMethod', $null, $wi, @($MsiFullPath, 0))
        $view = $db.GetType().InvokeMember('OpenView', 'InvokeMethod', $null, $db, @("SELECT Value FROM Property WHERE Property='ProductVersion'"))
        $view.GetType().InvokeMember('Execute', 'InvokeMethod', $null, $view, $null) | Out-Null
        $rec = $view.GetType().InvokeMember('Fetch', 'InvokeMethod', $null, $view, $null)
        if ($null -ne $rec) {
            return [string]$rec.GetType().InvokeMember('StringData', 'GetProperty', $null, $rec, @(1))
        }
    } catch {
        Write-UpgradeLog "COM MSI ProductVersion lookup failed: $($_.Exception.Message)"
    } finally {
        foreach ($obj in @($rec, $view, $db, $wi)) {
            if ($null -ne $obj) {
                try { [void][Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj) } catch { }
            }
        }
        [GC]::Collect()
        [GC]::WaitForPendingFinalizers()
    }
    return $null
}

function Test-IncomingMsiAuthenticode([string]$MsiFullPath) {
    if (Test-IsReparsePoint $MsiFullPath) {
        Write-UpgradeLog "Refusing MSI because path is a reparse point: $MsiFullPath"
        return $false
    }
    $installedExe = '.\vindex-agent.exe'
    $installedSignedByViktrix = $false
    if (Test-Path -LiteralPath $installedExe -PathType Leaf) {
        $curSig = Get-AuthenticodeSignature -LiteralPath $installedExe -ErrorAction SilentlyContinue
        if ($curSig -and $curSig.Status -eq 'Valid' -and $curSig.SignerCertificate -and
            $curSig.SignerCertificate.Subject -match $VindexOrgRdnPattern) {
            $installedSignedByViktrix = $true
        }
    }
    $msiSig = Get-AuthenticodeSignature -LiteralPath $MsiFullPath -ErrorAction SilentlyContinue
    if ($null -eq $msiSig) {
        Write-UpgradeLog 'Authenticode inspection returned null; refusing MSI fail-closed.'
        return $false
    }
    if ($msiSig.Status -eq 'Valid') {
        $subj = if ($msiSig.SignerCertificate) { [string]$msiSig.SignerCertificate.Subject } else { '' }
        if ($subj -match $VindexOrgRdnPattern) {
            Write-UpgradeLog "Verified Valid Viktrix Authenticode signature on incoming MSI ($subj)."
            return $true
        }
        Write-UpgradeLog "Refusing MSI signed by unexpected publisher: $subj"
        return $false
    }
    if ($msiSig.Status -eq 'NotSigned' -and -not $installedSignedByViktrix) {
        Write-UpgradeLog 'NOTE: Unsigned lab build detected (installed vindex-agent.exe and incoming MSI are NotSigned); Authenticode gate enforces automatically once EV-signed build is installed.'
        return $true
    }
    Write-UpgradeLog "Refusing incoming MSI due to Authenticode status '$($msiSig.Status)' (installedSignedByViktrix=$installedSignedByViktrix)."
    return $false
}

function Set-RollbackDirAcl([string]$DirPath) {
    try {
        $acl = New-Object System.Security.AccessControl.DirectorySecurity
        $acl.SetAccessRuleProtection($true, $false)
        $flags = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor
                 [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
        $prop = [System.Security.AccessControl.PropagationFlags]::None
        $allow = [System.Security.AccessControl.AccessControlType]::Allow
        $full = [System.Security.AccessControl.FileSystemRights]::FullControl
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('NT AUTHORITY\SYSTEM', $full, $flags, $prop, $allow)))
        $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule('BUILTIN\Administrators', $full, $flags, $prop, $allow)))
        Set-Acl -LiteralPath $DirPath -AclObject $acl
    } catch {
        Write-UpgradeLog "Warning: could not tighten ACL on ${DirPath}: $($_.Exception.Message)"
    }
}

function Save-LastGoodMsiSnapshot([hashtable]$ProdInfo, [string]$FromVersion) {
    if ((Test-IsReparsePoint $RollbackDir) -or (Test-IsReparsePoint $RollbackMsi)) {
        Write-UpgradeLog "Refusing rollback snapshot: rollback path is a reparse point."
        return $false
    }
    [IO.Directory]::CreateDirectory($RollbackDir) | Out-Null
    Set-RollbackDirAcl $RollbackDir
    if ($null -eq $ProdInfo -or [string]::IsNullOrWhiteSpace([string]$ProdInfo.LocalPackage)) {
        Write-UpgradeLog 'No installed LocalPackage MSI found in Windows Installer registry.'
        return (Test-Path -LiteralPath $RollbackMsi -PathType Leaf)
    }
    $src = [string]$ProdInfo.LocalPackage
    if (-not (Test-Path -LiteralPath $src -PathType Leaf) -or (Test-IsReparsePoint $src)) {
        Write-UpgradeLog "Cached LocalPackage MSI unavailable or reparse point: $src"
        return (Test-Path -LiteralPath $RollbackMsi -PathType Leaf)
    }
    try {
        $tmp = "$RollbackMsi.tmp"
        Copy-Item -LiteralPath $src -Destination $tmp -Force
        Move-Item -LiteralPath $tmp -Destination $RollbackMsi -Force
        $sha = (Get-FileHash -LiteralPath $RollbackMsi -Algorithm SHA256).Hash.ToLowerInvariant()
        $meta = [ordered]@{
            from_version        = $FromVersion
            display_version     = [string]$ProdInfo.DisplayVersion
            local_package_sha256 = $sha
            snapshot_utc        = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        } | ConvertTo-Json -Compress
        [IO.File]::WriteAllText($RollbackMeta, $meta + [Environment]::NewLine, (New-Object System.Text.UTF8Encoding($false)))
        Write-UpgradeLog "Snapshotted N-1 LocalPackage ($src, version=$($ProdInfo.DisplayVersion), sha256=$sha) -> $RollbackMsi"
        return $true
    } catch {
        Write-UpgradeLog "Failed to snapshot N-1 MSI: $($_.Exception.Message)"
        return $false
    }
}

function Stop-AgentServicesClean {
    Get-Process -Name 'win32ui' -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
    foreach ($svcName in @('VindexSvc', 'WazuhSvc')) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if ($null -ne $svc -and $svc.Status -ne 'Stopped') {
            Write-UpgradeLog "Stopping service $svcName..."
            try { Stop-Service -Name $svcName -Force -ErrorAction SilentlyContinue } catch { }
        }
    }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    while ($sw.Elapsed.TotalSeconds -lt $ServiceStopDrainSeconds) {
        $anyRunning = $false
        foreach ($svcName in @('VindexSvc', 'WazuhSvc')) {
            $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
            if ($null -ne $svc -and $svc.Status -ne 'Stopped') { $anyRunning = $true }
        }
        if ($null -ne (Get-AgentProcess)) { $anyRunning = $true }
        if (-not $anyRunning) { break }
        Start-Sleep -Milliseconds 500
    }
    # Clear stale state file while service is stopped so post-upgrade health checks
    # cannot be fooled by a pre-upgrade status='connected' line if the new agent crashes.
    Remove-Item -LiteralPath $StateFilePath -Force -ErrorAction SilentlyContinue
    Write-UpgradeLog "Service drain finished in $([math]::Round($sw.Elapsed.TotalSeconds, 1))s."
}

function Invoke-MsiInstall([string]$MsiPath, [string]$InstallDir, [string]$MsiLogPath) {
    $msiArgs = @(
        '/i', "`"$MsiPath`"",
        "APPLICATIONFOLDER=`"$InstallDir`"",
        'WIXUI_INSTALLDIR=APPLICATIONFOLDER',
        'REBOOT=ReallySuppress',
        '/qn',
        '/l*v', "`"$MsiLogPath`""
    )
    Write-UpgradeLog "Running msiexec.exe $($msiArgs -join ' ')"
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        try {
            $proc = Start-Process -FilePath 'msiexec.exe' -ArgumentList $msiArgs -Wait -NoNewWindow -PassThru
            $rc = [int]$proc.ExitCode
            Write-UpgradeLog "msiexec.exe finished (attempt $attempt) with exit code: $rc"
            if ($rc -eq 1618 -and $attempt -lt 3) {
                Start-Sleep -Seconds 10
                continue
            }
            return $rc
        } catch {
            Write-UpgradeLog "msiexec.exe invocation error (attempt $attempt): $($_.Exception.Message)"
            return -1
        }
    }
    return -1
}

function Read-FreshAgentStatus([DateTime]$NotBeforeUtc) {
    if (-not (Test-Path -LiteralPath $StateFilePath -PathType Leaf)) { return 'missing' }
    $fi = Get-Item -LiteralPath $StateFilePath -ErrorAction SilentlyContinue
    if ($null -eq $fi -or $fi.LastWriteTimeUtc -lt $NotBeforeUtc) { return 'stale' }
    $m = Select-String -LiteralPath $StateFilePath -Pattern "^status='([^']+)'" -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($null -eq $m) { return 'unparsed' }
    return [string]$m.Matches[0].Groups[1].Value
}

function Wait-PostUpgradeHealth([string]$ExpectedProductVersion, [bool]$RequireSysmon, [int]$TimeoutSeconds) {
    $startUtc = [DateTime]::UtcNow.AddSeconds(-1)
    $svcName = Get-AgentServiceName
    Write-UpgradeLog "Starting $svcName and running ${TimeoutSeconds}s health gate (target=$ExpectedProductVersion, requireSysmon=$RequireSysmon)."
    $startAttempts = 0
    $lastStartUtc = [DateTime]::MinValue
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $lastReasons = @('timeout')
    $lastStatus = 'missing'
    $sysmonOk = -not $RequireSysmon

    while ($sw.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        if (($null -eq $svc -or $svc.Status -eq 'Stopped') -and $startAttempts -lt 3 -and
            (([DateTime]::UtcNow - $lastStartUtc).TotalSeconds -ge 15)) {
            $startAttempts++
            $lastStartUtc = [DateTime]::UtcNow
            try { Start-Service -Name $svcName -ErrorAction SilentlyContinue } catch { }
        }
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        $svcRunning = ($null -ne $svc -and [string]$svc.Status -eq 'Running' -and $null -ne (Get-AgentProcess))
        $lastStatus = Read-FreshAgentStatus $startUtc
        $connectedOk = ($lastStatus -eq 'connected')

        $manifestVer = Get-InstalledManifestVersion
        $versionOk = $true
        if (-not [string]::IsNullOrWhiteSpace($ExpectedProductVersion)) {
            if (-not [string]::IsNullOrWhiteSpace($manifestVer)) {
                $versionOk = ($manifestVer -eq $ExpectedProductVersion)
            } else {
                $prodNow = Get-InstalledProductInfo
                $versionOk = ($null -ne $prodNow -and [string]$prodNow.DisplayVersion -eq $ExpectedProductVersion)
            }
        }
        $sysmonOk = if ($RequireSysmon) { Test-SysmonServiceRunning } else { $true }

        $reasons = @()
        if (-not $versionOk) { $reasons += 'manifest_version_mismatch' }
        if (-not $svcRunning) { $reasons += 'service_not_running' }
        if (-not $connectedOk) { $reasons += "agent_$lastStatus" }
        if (-not $sysmonOk) { $reasons += 'sysmon_not_running' }
        $lastReasons = $reasons

        if ($reasons.Count -eq 0) {
            Write-UpgradeLog "Health gate PASSED in $([math]::Round($sw.Elapsed.TotalSeconds, 1))s (version=$ExpectedProductVersion, service=$svcName Running, status=connected, sysmonOk=$sysmonOk)."
            return @{ Passed = $true; Reasons = @('ok'); Status = $lastStatus; SysmonOk = $sysmonOk }
        }
        Start-Sleep -Seconds 2
    }

    Write-UpgradeLog "Health gate FAILED after ${TimeoutSeconds}s: $($lastReasons -join ', ') (status=$lastStatus, sysmonOk=$sysmonOk)."
    return @{ Passed = $false; Reasons = $lastReasons; Status = $lastStatus; SysmonOk = $sysmonOk }
}

function ConvertTo-CanonicalFlatJson([System.Collections.IDictionary]$Map) {
    $keys = @($Map.Keys | Sort-Object { [string]$_ })
    $parts = New-Object System.Collections.Generic.List[string]
    foreach ($k in $keys) {
        $v = $Map[$k]
        $ek = ([string]$k).Replace('\', '\\').Replace('"', '\"')
        if ($v -is [bool]) {
            $ev = if ($v) { 'true' } else { 'false' }
        } elseif ($v -is [int] -or $v -is [long]) {
            $ev = [string]$v
        } else {
            $s = if ($null -eq $v) { '' } else { [string]$v }
            $s = ($s -replace '[\x00-\x1f]', '').Replace('\', '\\').Replace('"', '\"')
            $ev = '"' + $s + '"'
        }
        $parts.Add('"' + $ek + '":' + $ev)
    }
    return '{' + ($parts -join ',') + '}'
}

function Get-ClientKeysIdentity {
    $ckPath = '.\client.keys'
    if (-not (Test-Path -LiteralPath $ckPath -PathType Leaf)) { return $null }
    try {
        foreach ($line in (Get-Content -LiteralPath $ckPath -ErrorAction Stop)) {
            $t = $line.TrimEnd("`r")
            if ([string]::IsNullOrEmpty($t) -or $t.StartsWith('#') -or $t.StartsWith(' ')) { continue }
            $parts = $t.Split(' ')
            if ($parts.Length -eq 4 -and -not $parts[1].StartsWith('#') -and -not $parts[1].StartsWith('!')) {
                return @{ AgentId = $parts[0]; RawKey = $parts[3] }
            }
        }
    } catch { }
    return $null
}

function Compute-ReceiptHmacHex([string]$CanonicalBody, [hashtable]$Identity) {
    if ($null -eq $Identity) { return $null }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $saltBytes = $utf8.GetBytes([string]$Identity.AgentId)
    $ikmBytes = $utf8.GetBytes([string]$Identity.RawKey)
    $infoBytes = $utf8.GetBytes('vindex-update-receipt-v1')
    $infoWithCounter = New-Object byte[] ($infoBytes.Length + 1)
    [Buffer]::BlockCopy($infoBytes, 0, $infoWithCounter, 0, $infoBytes.Length)
    $infoWithCounter[$infoBytes.Length] = 1

    $hExtract = New-Object System.Security.Cryptography.HMACSHA256 (,$saltBytes)
    $prk = $hExtract.ComputeHash($ikmBytes)
    $hExtract.Dispose()

    $hExpand = New-Object System.Security.Cryptography.HMACSHA256 (,$prk)
    $okm = $hExpand.ComputeHash($infoWithCounter)
    $hExpand.Dispose()

    $hMac = New-Object System.Security.Cryptography.HMACSHA256 (,$okm)
    $tag = $hMac.ComputeHash($utf8.GetBytes($CanonicalBody))
    $hMac.Dispose()

    [Array]::Clear($ikmBytes, 0, $ikmBytes.Length)
    [Array]::Clear($prk, 0, $prk.Length)
    [Array]::Clear($okm, 0, $okm.Length)
    return ([BitConverter]::ToString($tag)).Replace('-', '').ToLowerInvariant()
}

function Write-UpdateReceipt(
    [string]$Outcome,
    [string]$FromVersion,
    [string]$TargetVersion,
    [string]$FinalVersion,
    [int]$MsiExitCode,
    [int]$RollbackExitCode,
    [bool]$Reconnected,
    [bool]$SysmonOk,
    [string[]]$Reasons
) {
    try {
        $id = Get-ClientKeysIdentity
        $agentId = if ($null -ne $id) { [string]$id.AgentId } else { 'unknown' }
        $body = [ordered]@{
            agent_id           = $agentId
            channel            = 'wpk'
            final_version      = $FinalVersion
            from_version       = $FromVersion
            health_reasons     = ($Reasons -join ',')
            msi_exit_code      = $MsiExitCode
            os                 = 'windows'
            outcome            = $Outcome
            reconnected        = $Reconnected
            rollback_exit_code = $RollbackExitCode
            sysmon_ok          = $SysmonOk
            target_version     = $TargetVersion
            timestamp_utc      = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            vindex_update_v    = 1
        }
        $canonical = ConvertTo-CanonicalFlatJson $body
        $hmac = Compute-ReceiptHmacHex -CanonicalBody $canonical -Identity $id
        if ($null -ne $hmac) {
            $body['receipt_hmac'] = $hmac
            $line = ConvertTo-CanonicalFlatJson $body
        } else {
            $line = $canonical
        }
        [IO.Directory]::CreateDirectory('.\active-response') | Out-Null
        [IO.File]::AppendAllText($ActiveRespLog, $line + "`n", (New-Object System.Text.UTF8Encoding($false)))
        Write-UpgradeLog "Wrote vindex_update_v=1 receipt to $ActiveRespLog (outcome=$Outcome, from=$FromVersion, target=$TargetVersion, final=$FinalVersion)."
    } catch {
        Write-UpgradeLog "Warning: failed to emit update receipt: $($_.Exception.Message)"
    }
}

function Remove-UpgradeScratch {
    Remove-Item -Path '.\upgrade\*' -Exclude '*.log', 'upgrade_result' -ErrorAction SilentlyContinue
    Remove-Item -Path '.\vindex-agent*.msi' -ErrorAction SilentlyContinue
    Remove-Item -Path '.\wazuh-agent*.msi' -ErrorAction SilentlyContinue
    Remove-Item -Path '.\do_upgrade.ps1' -ErrorAction SilentlyContinue
}

# --- Main ---
if (Test-Path -LiteralPath $LockFile) {
    Write-UpgradeLog 'There is an upgrade in progress. Aborting...'
    exit 1
}
[IO.Directory]::CreateDirectory('.\upgrade') | Out-Null
[IO.File]::WriteAllText($LockFile, "0`r`n", [System.Text.Encoding]::ASCII)
Remove-Item -LiteralPath $LogFile -Force -ErrorAction SilentlyContinue

try {
    $wazuhDir = Get-VindexInstallDir
    $currentDir = (Get-Location).Path.TrimEnd('\')
    if (-not $wazuhDir.Equals($currentDir, [StringComparison]::OrdinalIgnoreCase)) {
        Write-UpgradeLog "Current working directory ($currentDir) != installation directory ($wazuhDir). Aborting."
        Write-UpgradeResult '2'
        Remove-UpgradeScratch
        exit 1
    }

    $prodBefore = Get-InstalledProductInfo
    $fromManifest = Get-InstalledManifestVersion
    $fromVersion = if ($fromManifest) { $fromManifest } elseif ($prodBefore -and $prodBefore.DisplayVersion) { [string]$prodBefore.DisplayVersion } else { Get-BaseAgentVersion }
    $sysmonOwned = Test-SysmonInstalledByVindex
    Write-UpgradeLog "Upgrade starting: from_version=$fromVersion, base_version=$(Get-BaseAgentVersion), sysmon_owned=$sysmonOwned."

    $msiItem = Get-UpgradeMsiItem
    if ($null -eq $msiItem) {
        Write-UpgradeLog 'No upgrade MSI found in agent directory.'
        Write-UpgradeResult '2'
        Write-UpdateReceipt -Outcome 'failed' -FromVersion $fromVersion -TargetVersion '' -FinalVersion $fromVersion -MsiExitCode -1 -RollbackExitCode -1 -Reconnected $true -SysmonOk (Test-SysmonServiceRunning) -Reasons @('msi_missing')
        Remove-UpgradeScratch
        try { Restart-Service -Name (Get-AgentServiceName) -Force -ErrorAction SilentlyContinue } catch { }
        exit 1
    }

    $targetVersion = Get-MsiProductVersionCom $msiItem.FullName
    if ([string]::IsNullOrWhiteSpace($targetVersion)) { $targetVersion = '' }
    Write-UpgradeLog "Incoming MSI: $($msiItem.Name) (ProductVersion=$targetVersion)."

    if (-not (Test-IncomingMsiAuthenticode $msiItem.FullName)) {
        Write-UpgradeResult '2'
        Write-UpdateReceipt -Outcome 'failed' -FromVersion $fromVersion -TargetVersion $targetVersion -FinalVersion $fromVersion -MsiExitCode -1 -RollbackExitCode -1 -Reconnected $true -SysmonOk (Test-SysmonServiceRunning) -Reasons @('authenticode_refused')
        Remove-UpgradeScratch
        try { Restart-Service -Name (Get-AgentServiceName) -Force -ErrorAction SilentlyContinue } catch { }
        exit 1
    }

    $haveRollback = Save-LastGoodMsiSnapshot -ProdInfo $prodBefore -FromVersion $fromVersion
    Write-UpgradeLog "Rollback snapshot available: $haveRollback ($RollbackMsi)."

    Stop-AgentServicesClean
    Remove-Item -LiteralPath $ResultFile -Force -ErrorAction SilentlyContinue

    $msiExit = Invoke-MsiInstall -MsiPath $msiItem.FullName -InstallDir $wazuhDir -MsiLogPath '.\upgrade\msi_install.log'
    $health = @{ Passed = $false; Reasons = @("msi_exit_$msiExit"); Status = 'not_started'; SysmonOk = $false }
    if ($msiExit -eq 0) {
        $health = Wait-PostUpgradeHealth -ExpectedProductVersion $targetVersion -RequireSysmon $sysmonOwned -TimeoutSeconds $HealthTimeoutSeconds
    } else {
        Write-UpgradeLog "msiexec failed with exit code $msiExit; skipping forward health wait and triggering rollback."
    }

    if ($msiExit -eq 0 -and $health.Passed) {
        $finalVer = Get-InstalledManifestVersion
        if ([string]::IsNullOrWhiteSpace($finalVer)) { $finalVer = $targetVersion }
        Write-UpgradeResult '0'
        Start-Sleep -Seconds 5
        Write-UpdateReceipt -Outcome 'succeeded' -FromVersion $fromVersion -TargetVersion $targetVersion -FinalVersion $finalVer -MsiExitCode $msiExit -RollbackExitCode -1 -Reconnected $true -SysmonOk ([bool]$health.SysmonOk) -Reasons @('ok')
        Write-UpgradeLog "Upgrade succeeded: $fromVersion -> $finalVer."
    } else {
        Write-UpgradeLog "Initiating automatic N-1 rollback to $fromVersion (reasons: $($health.Reasons -join ', '))."
        $rbExit = -1
        $rbConnected = $false
        $rbSysmon = $false
        $outcome = 'rollback_failed'
        if ($haveRollback -and (Test-Path -LiteralPath $RollbackMsi -PathType Leaf) -and -not (Test-IsReparsePoint $RollbackMsi)) {
            Stop-AgentServicesClean
            $rbExit = Invoke-MsiInstall -MsiPath (Resolve-Path -LiteralPath $RollbackMsi).Path -InstallDir $wazuhDir -MsiLogPath '.\upgrade\msi_rollback.log'
            # Write WM_UPGRADE_FAILED ("2") BEFORE starting the rolled-back agent so
            # wm_agent_upgrade_check_status (30s wait after StartMQ) always observes it.
            Write-UpgradeResult '2'
            $rbHealth = Wait-PostUpgradeHealth -ExpectedProductVersion $fromVersion -RequireSysmon $sysmonOwned -TimeoutSeconds $RollbackReconnectSeconds
            $rbConnected = ($rbHealth.Status -eq 'connected')
            $rbSysmon = [bool]$rbHealth.SysmonOk
            if ($rbExit -eq 0 -and $rbConnected) {
                $outcome = 'rolled_back'
            }
        } else {
            Write-UpgradeLog 'No rollback MSI available; attempting to restart service and reporting failure.'
            Write-UpgradeResult '2'
            try { Start-Service -Name (Get-AgentServiceName) -ErrorAction SilentlyContinue } catch { }
        }
        $prodAfter = Get-InstalledProductInfo
        $finalAfter = Get-InstalledManifestVersion
        if ([string]::IsNullOrWhiteSpace($finalAfter) -and $prodAfter) { $finalAfter = [string]$prodAfter.DisplayVersion }
        if ([string]::IsNullOrWhiteSpace($finalAfter)) { $finalAfter = Get-BaseAgentVersion }
        Start-Sleep -Seconds 5
        Write-UpdateReceipt -Outcome $outcome -FromVersion $fromVersion -TargetVersion $targetVersion -FinalVersion $finalAfter -MsiExitCode $msiExit -RollbackExitCode $rbExit -Reconnected $rbConnected -SysmonOk $rbSysmon -Reasons $health.Reasons
        Write-UpgradeLog "Rollback finished: outcome=$outcome, rollback_exit=$rbExit, reconnected=$rbConnected, final_version=$finalAfter."
    }
} finally {
    Remove-UpgradeScratch
}

exit 0
