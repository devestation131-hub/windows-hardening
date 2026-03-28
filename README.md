# 🛡️ Windows 10/11 Security Hardening Script
**Language:** PowerShell 5.1+ | **Author:** Zachari Higgins

CIS Benchmark-aligned hardening for Windows enterprise endpoints. Disables insecure services, configures firewall, enforces audit policies, applies registry hardening, removes bloatware, and generates HTML compliance reports.

## Sections
1. Disable insecure services (Remote Registry, Telemetry, Xbox, etc.)
2. Firewall configuration (block inbound, enable logging)
3. Audit policies (logon, process creation, credential validation)
4. Registry hardening (disable SMBv1, WDigest, LLMNR, enable UAC)
5. Bloatware removal
6. HTML compliance report generation

## Usage
```powershell
.\Harden-Windows.ps1 -DryRun
.\Harden-Windows.ps1
.\Harden-Windows.ps1 -LogPath "C:\SecurityLogs"
```