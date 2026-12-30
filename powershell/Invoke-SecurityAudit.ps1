<#
.SYNOPSIS
    Säkerhetsrevision av Windows-miljö (endast läsning, inga ändringar).
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$LogDir = $(if ($PSScriptRoot) { Join-Path $PSScriptRoot "..\logs" } else { Join-Path (Get-Location) "..\logs" }),
    [string]$ReportDir = $(if ($PSScriptRoot) { Join-Path $PSScriptRoot "..\reports" } else { Join-Path (Get-Location) "..\reports" })
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$Timestamp = Get-Date -Format 'yyyyMMdd_HHmmss'
$IsoTimestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
$Findings = 0

$LogFile = Join-Path $LogDir "powershell_audit_$Timestamp.log"
$ReportFile = Join-Path $ReportDir "powershell_audit_$Timestamp.txt"

function Write-AuditLog {
    param([string]$Message, [ValidateSet('INFO','WARN','ERROR')][string]$Level = 'INFO')
    $line = "{0}`tPS1`t{1}`t{2}" -f $IsoTimestamp, $Level, $Message
    Write-Output $line
    Add-Content -Path $LogFile -Value $line -ErrorAction SilentlyContinue
    if ($Level -in @('WARN','ERROR')) { $script:Findings++ }
}

function Add-Finding {
    param([string]$Message)
    Add-Content -Path $ReportFile -Value $Message -ErrorAction SilentlyContinue
    Write-AuditLog -Message $Message -Level 'WARN'
}

function Test-PrivilegedAccounts {
    Write-AuditLog "Startar kontroll av privilegierade konton"
    try {
        $admins = Get-LocalGroupMember -Group "Administrators" -ErrorAction Stop
        Write-AuditLog "Antal medlemmar i Administrators: $($admins.Count)"
        foreach ($admin in $admins) { Write-AuditLog "  Admin: $($admin.Name)" }
    } catch {
        Write-AuditLog "Kunde inte läsa Administrators: $($_.Exception.Message)" 'WARN'
    }
    try {
        $inactive = Get-LocalUser -ErrorAction Stop | Where-Object { -not $_.Enabled }
        foreach ($u in $inactive) { Add-Finding "VARNING: Inaktivt lokalt konto: $($u.Name)" }
    } catch {
        Write-AuditLog "Kunde inte läsa lokala konton: $($_.Exception.Message)" 'WARN'
    }
}

function Test-FirewallProfiles {
    Write-AuditLog "Kontrollerar brandväggsprofiler"
    try {
        $profiles = Get-NetFirewallProfile -ErrorAction Stop
        foreach ($p in $profiles) {
            if (-not $p.Enabled) { Add-Finding "VARNING: Brandväggsprofil $($p.Name) är inaktiverad" }
            else { Write-AuditLog "OK: Brandvägg $($p.Name) Enabled=$($p.Enabled)" }
        }
    } catch {
        Write-AuditLog "Kunde inte läsa brandväggsprofiler: $($_.Exception.Message)" 'WARN'
    }
}

function Test-AuditPolicy {
    Write-AuditLog "Kontrollerar granskningspolicy"
    try {
        $audit = auditpol /get /category:* 2>$null
        if ($LASTEXITCODE -ne 0) { Write-AuditLog "auditpol returnerade felkod $LASTEXITCODE" 'WARN'; return }
        $noAudit = $audit | Select-String -Pattern 'Ingen granskning|No Auditing'
        if ($noAudit) { Add-Finding "VARNING: Granskningspolicy saknar aktiva kategorier" }
        else { Write-AuditLog "OK: Granskningspolicy har aktiva kategorier" }
    } catch {
        Write-AuditLog "Kunde inte läsa granskningspolicy: $($_.Exception.Message)" 'WARN'
    }
}

function Test-ExecutionPolicy {
    Write-AuditLog "Kontrollerar körningspolicy"
    try {
        $policy = Get-ExecutionPolicy -List
        foreach ($p in $policy) { Write-AuditLog "  $($p.Scope): $($p.ExecutionPolicy)" }
        $localMachine = ($policy | Where-Object { $_.Scope -eq 'LocalMachine' }).ExecutionPolicy
        if ($localMachine -eq 'Unrestricted' -or $localMachine -eq 'Bypass') {
            Add-Finding "VARNING: LocalMachine ExecutionPolicy är $localMachine"
        }
    } catch {
        Write-AuditLog "Kunde inte läsa körningspolicy: $($_.Exception.Message)" 'WARN'
    }
}

function Test-ScriptSignature {
    Write-AuditLog "Kontrollerar skriptets signatur"
    try {
        $sig = Get-AuthenticodeSignature -FilePath $PSCommandPath -ErrorAction Stop
        if ($sig.Status -ne 'Valid') { Write-AuditLog "VARNING: Ogiltig signatur ($($sig.Status))" 'WARN' }
        else { Write-AuditLog "Signatur verifierad: $($sig.SignerCertificate.Subject)" }
    } catch {
        Write-AuditLog "Kunde inte verifiera signatur: $($_.Exception.Message)" 'WARN'
    }
}

Write-AuditLog "=== Säkerhetsrevision startad ==="
Write-AuditLog "WhatIf: $($WhatIfPreference)"

if (-not (Test-Path $LogDir)) { New-Item -ItemType Directory -Path $LogDir -Force | Out-Null }
if (-not (Test-Path $ReportDir)) { New-Item -ItemType Directory -Path $ReportDir -Force | Out-Null }
Set-Content -Path $LogFile -Value "" -ErrorAction SilentlyContinue
Set-Content -Path $ReportFile -Value "" -ErrorAction SilentlyContinue

if ($PSCmdlet.ShouldProcess("System", "Kör säkerhetsrevision")) {
    Test-PrivilegedAccounts
    Test-FirewallProfiles
    Test-AuditPolicy
    Test-ExecutionPolicy
    Test-ScriptSignature
}

Write-AuditLog "=== Säkerhetsrevision avslutad ==="
Write-AuditLog "Antal flaggade avvikelser: $Findings"
Write-AuditLog "Logg: $LogFile"
Write-AuditLog "Rapport: $ReportFile"
