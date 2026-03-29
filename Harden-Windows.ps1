<#
.SYNOPSIS
    Harden-Windows.ps1 — Windows 10/11 Security Hardening Script
.DESCRIPTION
    CIS Benchmark-aligned hardening for Windows enterprise endpoints.
    Disables insecure services, configures firewall, enforces audit policies,
    removes bloatware, and generates a compliance report.
.AUTHOR
    Zachari Higgins
.USAGE
    # Dry run (report only, no changes):
    .\Harden-Windows.ps1 -DryRun

    # Full hardening:
    .\Harden-Windows.ps1

    # With custom log path:
    .\Harden-Windows.ps1 -LogPath "C:\SecurityLogs"
#>

param(
    [switch]$DryRun,
    [string]$LogPath = "$env:USERPROFILE\Desktop\HardeningReport"
)

$ErrorActionPreference = "SilentlyContinue"

# ─── Setup Logging ────────────────────────────────────────────────────────
$timestamp = Get-Date -Format "yyyyMMdd_HHmmss"
$logDir = $LogPath
$logFile = "$logDir\hardening_$timestamp.log"

if (-not (Test-Path $logDir)) { New-Item -ItemType Directory -Path $logDir -Force | Out-Null }

function Log {
    param([string]$Message, [string]$Level = "INFO")
    $entry = "[$(Get-Date -Format 'HH:mm:ss')] [$Level] $Message"
    $entry | Out-File -Append -FilePath $logFile
    switch ($Level) {
        "PASS"  { Write-Host "  [✓] $Message" -ForegroundColor Green }
        "FAIL"  { Write-Host "  [✗] $Message" -ForegroundColor Red }
        "WARN"  { Write-Host "  [!] $Message" -ForegroundColor Yellow }
        "SKIP"  { Write-Host "  [~] $Message" -ForegroundColor DarkGray }
        default { Write-Host "  [*] $Message" -ForegroundColor Cyan }
    }
}

function Apply {
    param([string]$Name, [scriptblock]$Action)
    if ($DryRun) {
        Log "$Name (DRY RUN — would apply)" "SKIP"
        return
    }
    try {
        & $Action
        Log "$Name" "PASS"
    } catch {
        Log "$Name — FAILED: $_" "FAIL"
    }
}

Write-Host "`n=============================================" -ForegroundColor Cyan
Write-Host "  Windows Security Hardening Script" -ForegroundColor Cyan
Write-Host "  Mode: $(if ($DryRun) {'DRY RUN'} else {'LIVE'})" -ForegroundColor $(if ($DryRun) {"Yellow"} else {"Green"})
Write-Host "=============================================`n" -ForegroundColor Cyan

# ─── 1. Disable Insecure Services ─────────────────────────────────────────
Write-Host "[Section 1] Disabling insecure services..." -ForegroundColor White
$disableServices = @(
    @{Name="RemoteRegistry"; Desc="Remote Registry"},
    @{Name="Fax"; Desc="Fax Service"},
    @{Name="TapiSrv"; Desc="Telephony"},
    @{Name="WMPNetworkSvc"; Desc="Windows Media Player Network Sharing"},
    @{Name="XblAuthManager"; Desc="Xbox Live Auth Manager"},
    @{Name="XblGameSave"; Desc="Xbox Live Game Save"},
    @{Name="DiagTrack"; Desc="Connected User Experiences and Telemetry"},
    @{Name="dmwappushservice"; Desc="WAP Push Message Routing"},
    @{Name="lfsvc"; Desc="Geolocation Service"},
    @{Name="MapsBroker"; Desc="Downloaded Maps Manager"}
)

foreach ($svc in $disableServices) {
    $existing = Get-Service -Name $svc.Name -ErrorAction SilentlyContinue
    if ($existing) {
        Apply "Disable $($svc.Desc) ($($svc.Name))" {
            Stop-Service -Name $svc.Name -Force
            Set-Service -Name $svc.Name -StartupType Disabled
        }
    }
}

# ─── 2. Firewall Configuration ────────────────────────────────────────────
Write-Host "`n[Section 2] Configuring Windows Firewall..." -ForegroundColor White

Apply "Enable firewall for all profiles" {
    Set-NetFirewallProfile -Profile Domain,Public,Private -Enabled True
}

Apply "Set default inbound to Block" {
    Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultInboundAction Block
}

Apply "Set default outbound to Allow" {
    Set-NetFirewallProfile -Profile Domain,Public,Private -DefaultOutboundAction Allow
}

Apply "Enable firewall logging" {
    Set-NetFirewallProfile -Profile Domain,Public,Private -LogAllowed True -LogBlocked True -LogFileName "$env:SystemRoot\System32\LogFiles\Firewall\pfirewall.log" -LogMaxSizeKilobytes 16384
}

# ─── 3. Audit Policies ────────────────────────────────────────────────────
Write-Host "`n[Section 3] Configuring audit policies..." -ForegroundColor White

$auditPolicies = @(
    @{Sub="Logon"; Success="enable"; Failure="enable"},
    @{Sub="Logoff"; Success="enable"; Failure="disable"},
    @{Sub="Account Lockout"; Success="enable"; Failure="enable"},
    @{Sub="Special Logon"; Success="enable"; Failure="enable"},
    @{Sub="Process Creation"; Success="enable"; Failure="enable"},
    @{Sub="Credential Validation"; Success="enable"; Failure="enable"},
    @{Sub="Security Group Management"; Success="enable"; Failure="enable"},
    @{Sub="User Account Management"; Success="enable"; Failure="enable"}
)

foreach ($pol in $auditPolicies) {
    Apply "Audit: $($pol.Sub)" {
        auditpol /set /subcategory:"$($pol.Sub)" /success:$($pol.Success) /failure:$($pol.Failure) | Out-Null
    }
}

# ─── 4. Registry Hardening ────────────────────────────────────────────────
Write-Host "`n[Section 4] Applying registry hardening..." -ForegroundColor White

$regSettings = @(
    @{Path="HKLM:\SOFTWARE\Policies\Microsoft\Windows\Installer"; Name="AlwaysInstallElevated"; Value=0; Type="DWord"; Desc="Disable AlwaysInstallElevated"},
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Control\Lsa"; Name="LmCompatibilityLevel"; Value=5; Type="DWord"; Desc="NTLMv2 only (disable LM/NTLM)"},
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters"; Name="SMB1"; Value=0; Type="DWord"; Desc="Disable SMBv1"},
    @{Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name="EnableLUA"; Value=1; Type="DWord"; Desc="Enable UAC"},
    @{Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System"; Name="ConsentPromptBehaviorAdmin"; Value=2; Type="DWord"; Desc="UAC prompt for admin consent"},
    @{Path="HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"; Name="EnableScriptBlockLogging"; Value=1; Type="DWord"; Desc="Enable PowerShell script block logging"},
    @{Path="HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription"; Name="EnableTranscripting"; Value=1; Type="DWord"; Desc="Enable PowerShell transcription"},
    @{Path="HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest"; Name="UseLogonCredential"; Value=0; Type="DWord"; Desc="Disable WDigest credential caching"},
    @{Path="HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer"; Name="NoAutorun"; Value=1; Type="DWord"; Desc="Disable AutoRun"},
    @{Path="HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient"; Name="EnableMulticast"; Value=0; Type="DWord"; Desc="Disable LLMNR"}
)

foreach ($reg in $regSettings) {
    Apply $reg.Desc {
        if (-not (Test-Path $reg.Path)) { New-Item -Path $reg.Path -Force | Out-Null }
        Set-ItemProperty -Path $reg.Path -Name $reg.Name -Value $reg.Value -Type $reg.Type
    }
}

# ─── 5. Remove Bloatware ──────────────────────────────────────────────────
Write-Host "`n[Section 5] Removing bloatware..." -ForegroundColor White

$bloatware = @(
    "Microsoft.BingWeather", "Microsoft.GetHelp", "Microsoft.Getstarted",
    "Microsoft.MicrosoftOfficeHub", "Microsoft.MicrosoftSolitaireCollection",
    "Microsoft.People", "Microsoft.SkypeApp", "Microsoft.WindowsFeedbackHub",
    "Microsoft.Xbox*", "Microsoft.ZuneMusic", "Microsoft.ZuneVideo",
    "king.com.*", "Microsoft.MixedReality.Portal"
)

foreach ($app in $bloatware) {
    $pkg = Get-AppxPackage -Name $app -ErrorAction SilentlyContinue
    if ($pkg) {
        Apply "Remove $app" { $pkg | Remove-AppxPackage -ErrorAction SilentlyContinue }
    }
}

# ─── 6. Generate Compliance Report ────────────────────────────────────────
Write-Host "`n[Section 6] Generating compliance report..." -ForegroundColor White

$reportPath = "$logDir\compliance_$timestamp.html"
$checks = Get-Content $logFile | ForEach-Object {
    if ($_ -match "\[PASS\]") { @{status="PASS"; text=($_ -replace ".*\[PASS\]\s*", "")} }
    elseif ($_ -match "\[FAIL\]") { @{status="FAIL"; text=($_ -replace ".*\[FAIL\]\s*", "")} }
    elseif ($_ -match "\[SKIP\]") { @{status="SKIP"; text=($_ -replace ".*\[SKIP\]\s*", "")} }
}

$passCount = ($checks | Where-Object { $_.status -eq "PASS" }).Count
$failCount = ($checks | Where-Object { $_.status -eq "FAIL" }).Count
$skipCount = ($checks | Where-Object { $_.status -eq "SKIP" }).Count

$htmlRows = ($checks | ForEach-Object {
    $color = switch ($_.status) { "PASS" {"#00ff88"} "FAIL" {"#ff4466"} "SKIP" {"#888"} }
    "<tr><td style='color:$color;font-weight:700;'>$($_.status)</td><td>$($_.text)</td></tr>"
}) -join "`n"

@"
<!DOCTYPE html><html><head><meta charset="utf-8"><title>Hardening Report</title>
<style>body{font-family:'Segoe UI',monospace;background:#0d0e14;color:#c8ccd4;padding:40px;}
h1{color:#00ff88;}table{width:100%;border-collapse:collapse;}th{background:#1a1c26;color:#888;padding:10px;text-align:left;}
td{padding:8px 10px;border-bottom:1px solid #1a1c26;font-size:13px;}</style></head><body>
<h1>Windows Hardening — Compliance Report</h1>
<p style="color:#666;">Date: $(Get-Date) | Mode: $(if ($DryRun) {'DRY RUN'} else {'LIVE'})</p>
<p><span style="color:#00ff88;">PASS: $passCount</span> | <span style="color:#ff4466;">FAIL: $failCount</span> | <span style="color:#888;">SKIP: $skipCount</span></p>
<table><thead><tr><th>Status</th><th>Check</th></tr></thead><tbody>$htmlRows</tbody></table>
</body></html>
"@ | Out-File -FilePath $reportPath -Encoding utf8

Write-Host "`n=============================================" -ForegroundColor Cyan
Write-Host "  Hardening Complete!" -ForegroundColor Green
Write-Host "  Log: $logFile" -ForegroundColor Gray
Write-Host "  Report: $reportPath" -ForegroundColor Gray
Write-Host "  PASS: $passCount | FAIL: $failCount | SKIP: $skipCount" -ForegroundColor White
Write-Host "=============================================`n" -ForegroundColor Cyan
