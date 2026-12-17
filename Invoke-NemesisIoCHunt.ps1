<#
.SYNOPSIS
  Nemesis IoC log hunt - checks IIS W3C/HTTPERR logs, live TCP connections,
  Windows event logs, and directory traversal attempts.
.DESCRIPTION
  Run elevated on each server. Read-only. Outputs a CSV of findings.
  Compatible with PowerShell 4.0+ (Windows Server 2012 R2+).
.PARAMETER OutDir
  Where to write the findings CSV. Default: C:\Temp\Nemesis-IoC
.PARAMETER SinceDate
  Only scan logs/events from this date onward. Default: 3 days ago.
.EXAMPLE
  .\Invoke-NemesisIoCHunt.ps1 -OutDir D:\IR
#>
[CmdletBinding()]
param(
    [string]$OutDir = "C:\Temp\Nemesis-IoC",
    [datetime]$SinceDate = (Get-Date).AddDays(-3)
)

$ErrorActionPreference = "Continue"
$findings = New-Object System.Collections.Generic.List[object]

# --- IoC definitions ---
$ipPortIoCs = @(
    @{ IP = "45.86.68.64";     Ports = @(80);    Desc = "PowerShell staging infrastructure" }
    @{ IP = "68.164.5.179";    Ports = @(443);   Desc = "Suspected beacon proxy infrastructure" }
    @{ IP = "180.71.194.241";  Ports = @(5999,9999); Desc = "Suspected C2 infrastructure" }
    @{ IP = "38.242.137.130";  Ports = @(7000);  Desc = "Suspected C2 infrastructure" }
    @{ IP = "134.255.225.217"; Ports = @(8082);  Desc = "Suspected secondary comms infrastructure" }
    @{ IP = "52.128.242.90";   Ports = @(443);   Desc = "Sustained suspicious communications" }
    @{ IP = "89.180.86.231";   Ports = @(8085);  Desc = "Suspected C2 infrastructure" }
    @{ IP = "216.118.252.34";  Ports = @(443);   Desc = "Suspected secondary/fallback comms" }
    @{ IP = "2.57.122.129";    Ports = @(9099);  Desc = "Attempted secondary-stage communication" }
)
$domainIoCs = @("proxy2.plexmex1bcd.tech")
$allIPs = $ipPortIoCs | ForEach-Object { $_.IP }
$allIPsRegex = $allIPs -join '|'

$traversalPatterns = @(
    '\.\.\\', '\.\./', '%2e%2e%2f', '%2e%2e%5c',
    '%252e%252e%252f', '%252e%252e%255c', '\.\.%2f',
    '\.\.\.%2f', '/etc/passwd', '/winnt/system32/',
    '/boot\.ini', '/autoexec\.bat', '/win\.ini'
)
$traversalRegex = $traversalPatterns -join '|'

function Add-Finding {
    param([string]$Source, [string]$IoC, [string]$Port, [string]$Description,
          [string]$Timestamp, [string]$Details)
    $findings.Add([PSCustomObject]@{
        Timestamp   = $Timestamp
        Source      = $Source
        IoC         = $IoC
        Port        = $Port
        Description = $Description
        Details     = $Details
    })
}

# --- 1. IIS W3C logs (c-ip field) ---
Write-Host "[1/8] Scanning IIS W3C logs..." -ForegroundColor Yellow
$iisLogRoots = @("C:\inetpub\logs\LogFiles", "D:\inetpub\logs\LogFiles")
$iisLogRoots = $iisLogRoots | Where-Object { Test-Path $_ }

if ($iisLogRoots.Count -eq 0) {
    Write-Host "  No IIS log directories found, skipping." -ForegroundColor DarkYellow
}

foreach ($root in $iisLogRoots) {
    $logFiles = Get-ChildItem -Path $root -Recurse -Filter "u_ex*.log" -File -ErrorAction SilentlyContinue
    foreach ($lf in $logFiles) {
        if ($lf.LastWriteTime -lt $SinceDate) { continue }
        $fName = $lf.Name
        $fields = $null; $ciIdx = -1; $tsIdx = -1; $portIdx = -1; $uriIdx = -1; $qIdx = -1
        Get-Content $lf.FullName -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_ -match "^#Fields\s+(.+)") {
                $fields = $Matches[1].Trim() -split '\s+'
                $ciIdx  = [Array]::IndexOf($fields, "c-ip")
                $tsIdx  = [Array]::IndexOf($fields, "time-date")
                $portIdx = [Array]::IndexOf($fields, "cs-port")
                $uriIdx = [Array]::IndexOf($fields, "cs-uri-stem")
                $qIdx   = [Array]::IndexOf($fields, "cs-uri-query")
            }
            elseif ($_ -notmatch "^#" -and $fields) {
                # --- IP match (combined regex, single pass) ---
                if ($ciIdx -ge 0 -and $_ -match $allIPsRegex) {
                    $vals = $_ -split '\s+'
                    $cIp = $vals[$ciIdx]
                    $ts  = if ($tsIdx -ge 0 -and $vals.Count -gt $tsIdx) { "$($vals[$tsIdx]) $($vals[$tsIdx+1])" } else { $lf.LastWriteTime }
                    $port = if ($portIdx -ge 0 -and $vals.Count -gt $portIdx) { $vals[$portIdx] } else { "" }
                    $ioc = $ipPortIoCs | Where-Object { $_.IP -eq $cIp } | Select-Object -First 1
                    $desc = "IoC IP in IIS log"
                    if ($ioc -and $ioc.Desc) { $desc = $ioc.Desc }
                    Add-Finding -Source "IIS W3C ($fName)" -IoC $cIp -Port $port `
                        -Description $desc -Timestamp $ts -Details $_
                }
                # --- Traversal match ---
                elseif ($_ -match $traversalRegex) {
                    $vals = $_ -split '\s+'
                    $cIp = if ($ciIdx -ge 0 -and $vals.Count -gt $ciIdx) { $vals[$ciIdx] } else { "unknown" }
                    $uri = if ($uriIdx -ge 0 -and $vals.Count -gt $uriIdx) { $vals[$uriIdx] } else { "" }
                    $query = if ($qIdx -ge 0 -and $vals.Count -gt $qIdx) { $vals[$qIdx] } else { "" }
                    $ts  = if ($tsIdx -ge 0 -and $vals.Count -gt $tsIdx) { "$($vals[$tsIdx]) $($vals[$tsIdx+1])" } else { $lf.LastWriteTime }
                    Add-Finding -Source "IIS Traversal ($fName)" -IoC $cIp -Port "" `
                        -Description "Directory traversal attempt" -Timestamp $ts `
                        -Details "URI=$uri Query=$query"
                }
            }
        }
    }
}

# --- 2. HTTPERR logs (HTTP.sys) ---
Write-Host "[2/8] Scanning HTTPERR logs..." -ForegroundColor Yellow
$httpErrRoots = @("C:\Windows\System32\LogFiles\HTTPERR", "D:\Windows\System32\LogFiles\HTTPERR")
$httpErrRoots = $httpErrRoots | Where-Object { Test-Path $_ }
foreach ($root in $httpErrRoots) {
    $logFiles = Get-ChildItem -Path $root -Filter "httperr*.log" -File -ErrorAction SilentlyContinue
    foreach ($lf in $logFiles) {
        if ($lf.LastWriteTime -lt $SinceDate) { continue }
        $fName = $lf.Name
        $fields = $null; $ciIdx = -1; $tsIdx = -1
        Get-Content $lf.FullName -ErrorAction SilentlyContinue | ForEach-Object {
            if ($_ -match "^#Fields\s+(.+)") {
                $fields = $Matches[1].Trim() -split '\s+'
                $ciIdx = [Array]::IndexOf($fields, "c-ip")
                $tsIdx = [Array]::IndexOf($fields, "time-date")
            }
            elseif ($_ -notmatch "^#" -and $fields -and $ciIdx -ge 0 -and $_ -match $allIPsRegex) {
                $vals = $_ -split '\s+'
                $cIp = $vals[$ciIdx]
                $ts  = if ($tsIdx -ge 0 -and $vals.Count -gt $tsIdx) { "$($vals[$tsIdx]) $($vals[$tsIdx+1])" } else { $lf.LastWriteTime }
                $ioc = $ipPortIoCs | Where-Object { $_.IP -eq $cIp } | Select-Object -First 1
                $desc = "IoC IP in HTTPERR log"
                if ($ioc -and $ioc.Desc) { $desc = $ioc.Desc }
                Add-Finding -Source "HTTPERR ($fName)" -IoC $cIp -Port "" `
                    -Description $desc -Timestamp $ts -Details $_
            }
        }
    }
}

# --- 3. Live TCP connections ---
Write-Host "[3/8] Checking live TCP connections..." -ForegroundColor Yellow
$connections = Get-NetTCPConnection -State Established,Listen -ErrorAction SilentlyContinue
foreach ($conn in $connections) {
    $remoteIP = $conn.RemoteAddress
    $remotePort = $conn.RemotePort
    if (-not $remoteIP -or $remoteIP -eq "0.0.0.0" -or $remoteIP -like "fe80%*") { continue }
    foreach ($ioc in $ipPortIoCs) {
        if ($remoteIP -eq $ioc.IP -and ($ioc.Ports -contains $remotePort -or $remotePort -eq 0)) {
            $proc = (Get-Process -Id $conn.OwningProcess -ErrorAction SilentlyContinue).ProcessName
            Add-Finding -Source "Live TCP" -IoC $remoteIP -Port $remotePort `
                -Description $ioc.Desc -Timestamp (Get-Date -Format "yyyy-MM-dd HH:mm:ss") `
                -Details "PID=$($conn.OwningProcess) Proc=$proc State=$($conn.State)"
        }
    }
}

# --- 4. DNS cache / resolution check ---
Write-Host "[4/8] Checking DNS for domain IoCs..." -ForegroundColor Yellow
foreach ($domain in $domainIoCs) {
    $dnsCache = Get-DnsClientCache -ErrorAction SilentlyContinue | Where-Object {
        $_.Entry -like "*$domain*" -or $_.Name -like "*$domain*"
    }
    foreach ($entry in $dnsCache) {
        Add-Finding -Source "DNS Cache" -IoC $domain -Port "" `
            -Description "Domain in local DNS cache" -Timestamp $entry.TimeStamp `
            -Details "Name=$($entry.Name) Address=$($entry.Address)"
    }
    try {
        $resolved = Resolve-DnsName -Name $domain -ErrorAction Stop -DnsOnly
        foreach ($r in $resolved) {
            Add-Finding -Source "DNS Resolve" -IoC $domain -Port "" `
                -Description "Domain resolves" -Timestamp (Get-Date -Format "yyyy-MM-dd HH:mm:ss") `
                -Details "Resolved to $($r.IPAddress)"
        }
    } catch { }
}

# --- 5. Windows Security log (4624/4625) ---
Write-Host "[5/8] Scanning Security log (4624/4625)..." -ForegroundColor Yellow
try {
    $secEvents = Get-WinEvent -FilterHashtable @{
        LogName   = "Security"
        ID        = @(4624, 4625)
        StartTime = $SinceDate
    } -MaxEvents 20000 -ErrorAction SilentlyContinue
    foreach ($ev in $secEvents) {
        $props = $ev.Properties
        $srcIP = ""
        if ($ev.Id -eq 4624 -and $props.Count -gt 18) { $srcIP = $props[18].Value }
        if ($ev.Id -eq 4625 -and $props.Count -gt 17) { $srcIP = $props[17].Value }
        if ($srcIP -and $srcIP -ne "-" -and $allIPs -contains $srcIP) {
            $ioc = $ipPortIoCs | Where-Object { $_.IP -eq $srcIP } | Select-Object -First 1
            $desc = "Network logon from IoC IP"
            if ($ioc -and $ioc.Desc) { $desc = $ioc.Desc }
            Add-Finding -Source "Security Log (Event $($ev.Id))" -IoC $srcIP -Port "" `
                -Description $desc `
                -Timestamp $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss") `
                -Details "Account=$($props[5].Value) LogonType=$($props[7].Value)"
        }
    }
} catch { Write-Warning "Could not read Security log: $_" }

# --- 6. Firewall log ---
Write-Host "[6/8] Scanning Firewall log..." -ForegroundColor Yellow
try {
    $sysEvents = Get-WinEvent -FilterHashtable @{
        LogName   = "System"
        ProviderName = "Microsoft-Windows-Windows Firewall With Advanced Security"
        StartTime = $SinceDate
    } -MaxEvents 10000 -ErrorAction SilentlyContinue
    foreach ($ev in $sysEvents) {
        $msg = $ev.Message
        foreach ($ioc in $ipPortIoCs) {
            if ($msg -match [regex]::Escape($ioc.IP)) {
                Add-Finding -Source "Firewall Log" -IoC $ioc.IP -Port "" `
                    -Description $ioc.Desc -Timestamp $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss") `
                    -Details $msg.Substring(0, [Math]::Min(200, $msg.Length))
            }
        }
    }
} catch { Write-Warning "Could not read Firewall log: $_" }

# --- 7. Application log ---
Write-Host "[7/8] Scanning Application log..." -ForegroundColor Yellow
try {
    $appEvents = Get-WinEvent -FilterHashtable @{
        LogName   = "Application"
        StartTime = $SinceDate
    } -MaxEvents 20000 -ErrorAction SilentlyContinue
    foreach ($ev in $appEvents) {
        foreach ($ioc in $ipPortIoCs) {
            if ($ev.Message -match [regex]::Escape($ioc.IP)) {
                Add-Finding -Source "Application Log" -IoC $ioc.IP -Port "" `
                    -Description $ioc.Desc -Timestamp $ev.TimeCreated.ToString("yyyy-MM-dd HH:mm:ss") `
                    -Details $ev.Message.Substring(0, [Math]::Min(300, $ev.Message.Length))
            }
        }
    }
} catch { Write-Warning "Could not read Application log: $_" }

# --- 8. Output ---
Write-Host "[8/8] Writing report..." -ForegroundColor Yellow
if (-not (Test-Path $OutDir)) { New-Item -Path $OutDir -ItemType Directory -Force | Out-Null }
$csvPath = Join-Path $OutDir "Nemesis-IoC-Findings_$(Get-Date -Format 'yyyyMMdd_HHmmss').csv"
$findings | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

Write-Host ""
Write-Host "===========================================" -ForegroundColor Cyan
Write-Host "  Nemesis IoC Hunt - $env:COMPUTERNAME" -ForegroundColor Cyan
Write-Host "  Scanned since: $SinceDate" -ForegroundColor Cyan
Write-Host "  Findings: $($findings.Count)" -ForegroundColor $(if ($findings.Count -gt 0) { 'Red' } else { 'Green' })
Write-Host "  Report: $csvPath" -ForegroundColor Cyan
Write-Host "===========================================" -ForegroundColor Cyan

if ($findings.Count -gt 0) {
    $findings | Format-Table Timestamp, Source, IoC, Port, Description, Details -AutoSize -Wrap
} else {
    Write-Host "No IoC matches found." -ForegroundColor Green
}

exit $(if ($findings.Count -gt 0) { 1 } else { 0 })   