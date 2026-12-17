# Invoke-NemesisIoCHunt

**Free, read-only PowerShell script to check your Windows servers for indicators of compromise (IoCs) from the Nemesis APT campaign.**

By [CLICK MTAA TECHNOLOGIES](https://clickmtaa.com) · Graham Kasindo · [@clickmtaa](https://youtube.com/@clickmtaa)

---

## What it does

Run it elevated on a Windows Server host (PowerShell 4.0+) to find out whether any known Nemesis command-and-control, staging or proxy infrastructure has been contacted from, or referenced on, the machine.

| # | Source | What it matches |
|---|--------|-----------------|
| 1 | IIS W3C logs (`u_ex*.log`) | Client IP against 9 IoC IPs; directory traversal patterns in URI stem and query |
| 2 | HTTP.sys HTTPERR logs | Client IP against the same 9 IPs |
| 3 | Live TCP connections | Remote IP and port against the IoC table (Established and Listen) |
| 4 | DNS client cache | The staging domain `proxy2.plexmex1bcd.tech` |
| 5 | Security log (4624/4625) | Network logons from any IoC IP |
| 6 | System log (Windows Firewall) | Firewall events mentioning an IoC IP |
| 7 | Application log | Events mentioning an IoC IP (e.g. .NET/ASP.NET errors) |

## Safe by design

- **Read-only.** No files modified, no outbound connections started, no registry keys touched.
- Safe to run on production Exchange and web servers.
- Skips IIS log checks gracefully if the log folders do not exist.

## Usage

Run in an elevated PowerShell window.

```powershell
# Single server
.\Invoke-NemesisIoCHunt.ps1

# Custom output folder
.\Invoke-NemesisIoCHunt.ps1 -OutDir D:\IR

# Many servers at once (PowerShell Remoting)
Invoke-Command -ComputerName (Get-Content servers.txt) `
    -FilePath .\Invoke-NemesisIoCHunt.ps1 `
    -ArgumentList '-OutDir C:\Temp\Nemesis-IoC'
```

### Parameters

| Parameter | Default | Description |
|-----------|---------|-------------|
| `-OutDir` | `C:\Temp\Nemesis-IoC` | Where the CSV report is written |
| `-SinceDate` | 3 days ago | Earliest timestamp to scan |

## Output

- **Console:** progress indicators, then a summary table of findings (Timestamp, Source, IoC, Port, Description, Details).
- **CSV:** `Nemesis-IoC-Findings_<yyyyMMdd_HHmmss>.csv` in the output folder.
- **Exit code:** `0` = clean, `1` = one or more findings. This makes it easy to wire into scheduled tasks or an RMM tool for automatic alerting.


## Found something?

Treat any finding as a lead, not a verdict. Isolate the host if needed, preserve logs, and investigate with your security team before taking further action. A clean result means none of these specific indicators were seen in the scanned window, not that the host is guaranteed safe.

## About

Built by **CLICK MTAA TECHNOLOGIES**. *Smart Learning, Street Thinking.*
Website: <https://clickmtaa.com>
