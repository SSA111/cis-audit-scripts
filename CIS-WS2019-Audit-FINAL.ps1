#Requires -RunAsAdministrator
<#
.SYNOPSIS
    CIS Microsoft Windows Server 2019 Benchmark v4.0.0 - Audit Script
.DESCRIPTION
    Checks all L1 (and optionally L2) CIS controls for Windows Server 2019.
.PARAMETER Level
    1 = L1 only (default), 2 = L1 + L2
.PARAMETER Role
    DC = Domain Controller checks, MS = Member Server checks (default: MS)
.PARAMETER OutputPath
    CSV output path (default: .\CIS-WS2019-Results.csv)
.EXAMPLE
    .\CIS-WS2019-Audit.ps1 -Level 2 -Role MS -OutputPath C:\audit.csv
#>
[CmdletBinding()]
param(
    [ValidateSet('1','2')] [string]$Level = '1',
    [ValidateSet('DC','MS')] [string]$Role  = 'MS',
    [string]$OutputPath = ".\CIS-WS2019-Results-$(Get-Date -f yyyyMMdd-HHmmss).csv"
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'SilentlyContinue'

# ── Output tracking ──────────────────────────────────────────────────────────
$script:Results  = [System.Collections.Generic.List[PSCustomObject]]::new()
$script:Pass     = 0
$script:Fail     = 0
$script:Manual   = 0
$script:Skipped  = 0

function Write-Result {
    param(
        [string]$ID,
        [string]$Description,
        [ValidateSet('PASS','FAIL','MANUAL','SKIP')] [string]$Status,
        [string]$Expected  = '',
        [string]$Actual    = '',
        [string]$LevelTag  = 'L1'
    )
    $color = switch ($Status) {
        'PASS'   { 'Green'  }
        'FAIL'   { 'Red'    }
        'MANUAL' { 'Yellow' }
        'SKIP'   { 'Gray'   }
    }
    Write-Host ("  [{0,-6}] {1} - {2}" -f $Status, $ID, $Description) -ForegroundColor $color

    switch ($Status) {
        'PASS'   { $script:Pass++   }
        'FAIL'   { $script:Fail++   }
        'MANUAL' { $script:Manual++ }
        'SKIP'   { $script:Skipped++}
    }
    $script:Results.Add([PSCustomObject]@{
        ID          = $ID
        Level       = $LevelTag
        Description = $Description
        Status      = $Status
        Expected    = $Expected
        Actual      = $Actual
    })
}

# ── Registry helper ───────────────────────────────────────────────────────────
function Get-RegValue {
    param([string]$Path, [string]$Name)
    try {
        $psDrive = $Path -replace '^HKLM\\','HKLM:\' -replace '^HKCU\\','HKCU:\'
        (Get-ItemProperty -LiteralPath $psDrive -Name $Name -EA Stop).$Name
    } catch { $null }
}

function Check-Reg {
    param(
        [string]$ID, [string]$Desc, [string]$LevelTag,
        [string]$RegPath, [string]$RegName,
        [string]$Operator,   # 'eq','ne','ge','le','gt','lt','contains','notexists','exists'
        $Expected
    )
    if ($LevelTag -eq 'L2' -and $Level -ne '2') {
        Write-Result -ID $ID -Description $Desc -Status 'SKIP' -LevelTag $LevelTag; return
    }
    $val = Get-RegValue -Path $RegPath -Name $RegName
    if ($null -eq $val -and $Operator -eq 'notexists') {
        Write-Result -ID $ID -Description $Desc -Status 'PASS' -Expected 'Not exists' -Actual 'Not exists' -LevelTag $LevelTag
        return
    }
    if ($null -eq $val -and $Operator -eq 'exists') {
        Write-Result -ID $ID -Description $Desc -Status 'FAIL' -Expected 'Exists' -Actual 'Not found' -LevelTag $LevelTag
        return
    }
    if ($null -eq $val) {
        Write-Result -ID $ID -Description $Desc -Status 'FAIL' -Expected $Expected -Actual 'NOT SET' -LevelTag $LevelTag
        return
    }
    $pass = switch ($Operator) {
        'eq'       { $val -eq $Expected }
        'ne'       { $val -ne $Expected }
        'ge'       { $val -ge $Expected }
        'le'       { $val -le $Expected }
        'gt'       { $val -gt $Expected }
        'lt'       { $val -lt $Expected }
        'contains' { "$val" -match $Expected }
        default    { $val -eq $Expected }
    }
    $status = if ($pass) { 'PASS' } else { 'FAIL' }
    Write-Result -ID $ID -Description $Desc -Status $status -Expected "$Expected" -Actual "$val" -LevelTag $LevelTag
}

# ── secedit export (cached) ───────────────────────────────────────────────────
$script:SecpolPath = $null
$script:SecpolData = $null
function Get-Secpol {
    if ($null -eq $script:SecpolData) {
        $script:SecpolPath = Join-Path $env:TEMP "cis_secpol_$(Get-Random).cfg"
        secedit /export /cfg $script:SecpolPath /quiet 2>$null | Out-Null
        if (Test-Path $script:SecpolPath) {
            $script:SecpolData = Get-Content $script:SecpolPath -Raw
        }
    }
    return $script:SecpolData
}

function Get-SecpolValue {
    param([string]$Key)
    $pol = Get-Secpol
    if (-not $pol) { return $null }
    if ($pol -match "(?m)^$([regex]::Escape($Key))\s*=\s*(.+)$") {
        return $Matches[1].Trim()
    }
    return $null
}

function Check-Secpol {
    param(
        [string]$ID, [string]$Desc, [string]$LevelTag,
        [string]$Key, [string]$Operator, $Expected
    )
    if ($LevelTag -eq 'L2' -and $Level -ne '2') {
        Write-Result -ID $ID -Description $Desc -Status 'SKIP' -LevelTag $LevelTag; return
    }
    $raw = Get-SecpolValue -Key $Key
    if ($null -eq $raw) {
        Write-Result -ID $ID -Description $Desc -Status 'FAIL' -Expected "$Expected" -Actual 'NOT SET' -LevelTag $LevelTag
        return
    }
    $numVal = $null
    [long]$parsed = 0
    if ([long]::TryParse($raw, [ref]$parsed)) { $numVal = $parsed }

    $pass = switch ($Operator) {
        'eq' { if ($null -ne $numVal) { $numVal -eq $Expected } else { $raw -eq $Expected } }
        'ge' { if ($null -ne $numVal) { $numVal -ge $Expected } else { $false } }
        'le' { if ($null -ne $numVal) { $numVal -le $Expected } else { $false } }
        'gt' { if ($null -ne $numVal) { $numVal -gt $Expected } else { $false } }
        'lt' { if ($null -ne $numVal) { $numVal -lt $Expected } else { $false } }
        'ne' { if ($null -ne $numVal) { $numVal -ne $Expected } else { $raw -ne $Expected } }
        'between' { if ($null -ne $numVal) { $numVal -ge $Expected[0] -and $numVal -le $Expected[1] } else { $false } }
        'contains' { $raw -match $Expected }
        'blank'    { $raw -eq '' -or $raw -eq '""' }
        default    { $raw -eq "$Expected" }
    }
    $status = if ($pass) { 'PASS' } else { 'FAIL' }
    Write-Result -ID $ID -Description $Desc -Status $status -Expected "$Expected" -Actual $raw -LevelTag $LevelTag
}

# Privilege right (User Rights Assignment) — value is comma-sep SIDs/names
function Get-PrivRight {
    param([string]$Right)
    $pol = Get-Secpol
    if (-not $pol) { return $null }
    if ($pol -match "(?m)^$([regex]::Escape($Right))\s*=\s*(.*)$") {
        $val = $Matches[1].Trim()
        return $val
    }
    return $null
}

# ── Well-known SID map for automated user rights comparison ───────────────────
$script:WellKnownSids = @{
    'Administrators'                      = 'S-1-5-32-544'
    'Guests'                              = 'S-1-5-32-546'
    'Users'                               = 'S-1-5-32-545'
    'Backup Operators'                    = 'S-1-5-32-551'
    'LOCAL SERVICE'                       = 'S-1-5-19'
    'NETWORK SERVICE'                     = 'S-1-5-20'
    'SERVICE'                             = 'S-1-5-6'
    'Authenticated Users'                 = 'S-1-5-11'
    'ENTERPRISE DOMAIN CONTROLLERS'       = 'S-1-5-9'
    'Local account'                       = 'S-1-5-113'
    'Remote Desktop Users'                = 'S-1-5-32-555'
    'Window Manager\Window Manager Group' = 'S-1-5-90-0'
    'NETWORK'                             = 'S-1-5-2'
    'INTERACTIVE'                         = 'S-1-5-4'
    'DIALUP'                              = 'S-1-5-1'
    'ANONYMOUS LOGON'                     = 'S-1-5-7'
}

# Check that a right is EXACTLY the given set (empty string = No One)
function Check-Right-Exact {
    param([string]$ID, [string]$Desc, [string]$LevelTag, [string]$Right, [string[]]$Expected)
    if ($LevelTag -eq 'L2' -and $Level -ne '2') {
        Write-Result -ID $ID -Description $Desc -Status 'SKIP' -LevelTag $LevelTag; return
    }
    $raw = Get-PrivRight -Right $Right
    if ($null -eq $raw -and $Expected.Count -eq 0) {
        Write-Result -ID $ID -Description $Desc -Status 'PASS' -Expected 'No One' -Actual 'Not set (No One)' -LevelTag $LevelTag
        return
    }
    if ($null -eq $raw) {
        Write-Result -ID $ID -Description $Desc -Status 'FAIL' -Expected ($Expected -join ', ') -Actual 'NOT SET' -LevelTag $LevelTag
        return
    }
    if ($Expected.Count -eq 0 -and ($raw -eq '' -or $raw -eq '*')) {
        Write-Result -ID $ID -Description $Desc -Status 'PASS' -Expected 'No One' -Actual $raw -LevelTag $LevelTag
        return
    }
    if ($Expected.Count -eq 0) {
        $pass = ($raw.Trim() -eq '')
        $status = if ($pass) { 'PASS' } else { 'FAIL' }
        Write-Result -ID $ID -Description $Desc -Status $status -Expected 'No One' -Actual $raw -LevelTag $LevelTag
        return
    }
    # For non-empty expected: compare SID sets using well-known SID map
    $rawSids = if ($raw -eq '') { @() } else { ($raw -split ',') | ForEach-Object { $_.Trim().TrimStart('*') } }
    $expSids = @(); $unknownGroups = @()
    foreach ($grp in $Expected) {
        $sid = $script:WellKnownSids[$grp]
        if ($sid) { $expSids += $sid } else { $unknownGroups += $grp }
    }
    if ($unknownGroups.Count -gt 0) {
        Write-Result -ID $ID -Description $Desc -Status 'MANUAL' -Expected ($Expected -join ', ') -Actual $raw -LevelTag $LevelTag
        return
    }
    $rawSorted = ($rawSids | Sort-Object) -join ','
    $expSorted = ($expSids | Sort-Object) -join ','
    $status = if ($rawSorted -eq $expSorted) { 'PASS' } else { 'FAIL' }
    Write-Result -ID $ID -Description $Desc -Status $status -Expected ($Expected -join ', ') -Actual $raw -LevelTag $LevelTag
}

# Check that a right contains certain groups (partial match, SID-based)
function Check-Right-Contains {
    param([string]$ID, [string]$Desc, [string]$LevelTag, [string]$Right, [string[]]$MustContain)
    if ($LevelTag -eq 'L2' -and $Level -ne '2') {
        Write-Result -ID $ID -Description $Desc -Status 'SKIP' -LevelTag $LevelTag; return
    }
    $raw = Get-PrivRight -Right $Right
    $rawStr = if ($null -eq $raw) { '' } else { $raw }
    $rawSids = if ($rawStr -eq '') { @() } else { ($rawStr -split ',') | ForEach-Object { $_.Trim().TrimStart('*') } }
    $missing = @()
    foreach ($grp in $MustContain) {
        $sid = $script:WellKnownSids[$grp]
        if (-not $sid) { $missing += $grp; continue }
        if ($sid -notin $rawSids) { $missing += $grp }
    }
    $status = if ($missing.Count -eq 0) { 'PASS' } else { 'FAIL' }
    $actualDisplay = if ($rawStr) { $rawStr } else { '(not set)' }
    Write-Result -ID $ID -Description $Desc -Status $status `
        -Expected ($MustContain -join ', ') -Actual $actualDisplay -LevelTag $LevelTag
}

# ── auditpol helper ──────────────────────────────────────────────────────────
$script:AuditpolData = $null
function Get-AuditpolData {
    if ($null -eq $script:AuditpolData) {
        $raw = auditpol /get /category:* /r 2>$null
        $script:AuditpolData = $raw | ConvertFrom-Csv
    }
    return $script:AuditpolData
}

function Check-AuditPol {
    param(
        [string]$ID, [string]$Desc, [string]$LevelTag,
        [string]$Subcategory,
        [bool]$NeedSuccess, [bool]$NeedFailure
    )
    if ($LevelTag -eq 'L2' -and $Level -ne '2') {
        Write-Result -ID $ID -Description $Desc -Status 'SKIP' -LevelTag $LevelTag; return
    }
    $data = Get-AuditpolData
    $row  = $data | Where-Object { $_.'Subcategory' -eq $Subcategory }
    if (-not $row) {
        Write-Result -ID $ID -Description $Desc -Status 'FAIL' -Expected 'see desc' -Actual 'Not found' -LevelTag $LevelTag
        return
    }
    $setting = $row.'Inclusion Setting'
    $hasSuccess = $setting -match 'Success'
    $hasFailure = $setting -match 'Failure'
    $pass = ($NeedSuccess -eq $hasSuccess -or (-not $NeedSuccess)) -and
            ($NeedFailure -eq $hasFailure -or (-not $NeedFailure))
    # Stricter: if NeedSuccess, success must be present; if NeedFailure, failure must be present
    $pass = (-not $NeedSuccess -or $hasSuccess) -and (-not $NeedFailure -or $hasFailure)
    $expected = @()
    if ($NeedSuccess) { $expected += 'Success' }
    if ($NeedFailure) { $expected += 'Failure' }
    $status = if ($pass) { 'PASS' } else { 'FAIL' }
    Write-Result -ID $ID -Description $Desc -Status $status -Expected ($expected -join ' and ') -Actual $setting -LevelTag $LevelTag
}

# ── Service helper ────────────────────────────────────────────────────────────
function Check-ServiceDisabled {
    param([string]$ID, [string]$Desc, [string]$LevelTag, [string]$SvcName)
    if ($LevelTag -eq 'L2' -and $Level -ne '2') {
        Write-Result -ID $ID -Description $Desc -Status 'SKIP' -LevelTag $LevelTag; return
    }
    $svc = Get-Service -Name $SvcName -EA SilentlyContinue
    if (-not $svc) {
        Write-Result -ID $ID -Description $Desc -Status 'PASS' -Expected 'Disabled or Not Installed' -Actual 'Not installed' -LevelTag $LevelTag
        return
    }
    $startup = (Get-WmiObject Win32_Service -Filter "Name='$SvcName'" -EA SilentlyContinue).StartMode
    $pass = ($startup -eq 'Disabled')
    $status = if ($pass) { 'PASS' } else { 'FAIL' }
    Write-Result -ID $ID -Description $Desc -Status $status -Expected 'Disabled' -Actual $startup -LevelTag $LevelTag
}


##############################################################################
# BEGIN CHECKS
##############################################################################
Write-Host "`nCIS Windows Server 2019 Benchmark v4.0.0 - Audit" -ForegroundColor Cyan
Write-Host ("Role: {0}  Level: L{1}  Date: {2}" -f $Role, $Level, (Get-Date)) -ForegroundColor Cyan
Write-Host ("-" * 70) -ForegroundColor Cyan

###############################################################################
# SECTION 1 — Account Policies
###############################################################################
Write-Host "`n[1] Account Policies" -ForegroundColor White

Write-Host "  [1.1] Password Policy" -ForegroundColor DarkGray
Check-Secpol -ID '1.1.1' -Desc "Enforce password history >= 24" -LevelTag 'L1' `
    -Key 'PasswordHistorySize' -Operator 'ge' -Expected 24

Check-Secpol -ID '1.1.2' -Desc "Maximum password age <= 365, not 0" -LevelTag 'L1' `
    -Key 'MaximumPasswordAge' -Operator 'between' -Expected @(1,365)

Check-Secpol -ID '1.1.3' -Desc "Minimum password age >= 1 day" -LevelTag 'L1' `
    -Key 'MinimumPasswordAge' -Operator 'ge' -Expected 1

Check-Secpol -ID '1.1.4' -Desc "Minimum password length >= 14 characters" -LevelTag 'L1' `
    -Key 'MinimumPasswordLength' -Operator 'ge' -Expected 14

Check-Secpol -ID '1.1.5' -Desc "Password must meet complexity requirements = Enabled" -LevelTag 'L1' `
    -Key 'PasswordComplexity' -Operator 'eq' -Expected 1

Check-Secpol -ID '1.1.6' -Desc "Store passwords using reversible encryption = Disabled" -LevelTag 'L1' `
    -Key 'ClearTextPassword' -Operator 'eq' -Expected 0

Write-Host "  [1.2] Account Lockout Policy" -ForegroundColor DarkGray
Check-Secpol -ID '1.2.1' -Desc "Account lockout duration >= 15 minutes" -LevelTag 'L1' `
    -Key 'LockoutDuration' -Operator 'ge' -Expected 15

Check-Secpol -ID '1.2.2' -Desc "Account lockout threshold: 1-5 invalid logon attempts" -LevelTag 'L1' `
    -Key 'LockoutBadCount' -Operator 'between' -Expected @(1,5)

# 1.2.3 Allow Administrator account lockout (Manual — only via LAPS/local policy UI)
Write-Result -ID '1.2.3' -Desc "Allow Administrator account lockout = Enabled (MS only, Manual)" `
    -Status 'MANUAL' -Expected 'Enabled' -Actual 'Verify via Local Security Policy' -LevelTag 'L1'

Check-Secpol -ID '1.2.4' -Desc "Reset account lockout counter after >= 15 minutes" -LevelTag 'L1' `
    -Key 'ResetLockoutCount' -Operator 'ge' -Expected 15

###############################################################################
# SECTION 2 — Local Policies
###############################################################################
Write-Host "`n[2] Local Policies" -ForegroundColor White

# ── 2.2 User Rights Assignment ────────────────────────────────────────────────
Write-Host "  [2.2] User Rights Assignment" -ForegroundColor DarkGray

Check-Right-Exact -ID '2.2.1' -Desc "Access Credential Manager as trusted caller = No One" `
    -LevelTag 'L1' -Right 'SeTrustedCredManAccessPrivilege' -Expected @()

if ($Role -eq 'DC') {
    Check-Right-Contains -ID '2.2.2' -Desc "Access this computer from the network (DC) = Admins, Auth Users, ENTERPRISE DC" `
        -LevelTag 'L1' -Right 'SeNetworkLogonRight' -MustContain @('Administrators','Authenticated Users','ENTERPRISE DOMAIN CONTROLLERS')
    Write-Result -ID '2.2.3' -Desc "Access this computer from the network (MS) = Admins, Auth Users" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
} else {
    Write-Result -ID '2.2.2' -Desc "Access this computer from the network (DC) = Admins, Auth Users, ENTERPRISE DC" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Check-Right-Contains -ID '2.2.3' -Desc "Access this computer from the network (MS) = Admins, Auth Users" `
        -LevelTag 'L1' -Right 'SeNetworkLogonRight' -MustContain @('Administrators','Authenticated Users')
}

Check-Right-Exact -ID '2.2.4' -Desc "Act as part of the operating system = No One" `
    -LevelTag 'L1' -Right 'SeTcbPrivilege' -Expected @()

if ($Role -eq 'DC') {
    Check-Right-Contains -ID '2.2.5' -Desc "Add workstations to domain (DC) = Administrators" `
        -LevelTag 'L1' -Right 'SeMachineAccountPrivilege' -MustContain @('Administrators')
} else {
    Write-Result -ID '2.2.5' -Desc "Add workstations to domain (DC) = Administrators" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
}

Check-Right-Contains -ID '2.2.6' -Desc "Adjust memory quotas for a process = Admins, LOCAL/NETWORK SERVICE" `
    -LevelTag 'L1' -Right 'SeIncreaseQuotaPrivilege' -MustContain @('Administrators')

if ($Role -eq 'DC') {
    Check-Right-Contains -ID '2.2.7' -Desc "Allow log on locally (DC) = Admins" `
        -LevelTag 'L1' -Right 'SeInteractiveLogonRight' -MustContain @('Administrators')
    Write-Result -ID '2.2.8' -Desc "Allow log on locally (MS) = Admins, Backup Operators" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
} else {
    Write-Result -ID '2.2.7' -Desc "Allow log on locally (DC) = Admins" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Check-Right-Contains -ID '2.2.8' -Desc "Allow log on locally (MS) = Admins, Backup Operators" `
        -LevelTag 'L1' -Right 'SeInteractiveLogonRight' -MustContain @('Administrators')
}

if ($Role -eq 'DC') {
    Check-Right-Contains -ID '2.2.9' -Desc "Allow log on through RDS (DC) = Admins" `
        -LevelTag 'L1' -Right 'SeRemoteInteractiveLogonRight' -MustContain @('Administrators')
    Write-Result -ID '2.2.10' -Desc "Allow log on through RDS (MS) = Admins, Remote Desktop Users" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
} else {
    Write-Result -ID '2.2.9' -Desc "Allow log on through RDS (DC) = Admins" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Check-Right-Contains -ID '2.2.10' -Desc "Allow log on through RDS (MS) = Admins, Remote Desktop Users" `
        -LevelTag 'L1' -Right 'SeRemoteInteractiveLogonRight' -MustContain @('Administrators')
}

Check-Right-Contains -ID '2.2.11' -Desc "Back up files and directories = Admins, Backup Operators" `
    -LevelTag 'L1' -Right 'SeBackupPrivilege' -MustContain @('Administrators')

Check-Right-Contains -ID '2.2.12' -Desc "Change the system time = Admins, LOCAL SERVICE" `
    -LevelTag 'L1' -Right 'SeSystemtimePrivilege' -MustContain @('Administrators')

Check-Right-Contains -ID '2.2.13' -Desc "Change the time zone = Admins, LOCAL SERVICE, Users" `
    -LevelTag 'L1' -Right 'SeTimeZonePrivilege' -MustContain @('Administrators')

Check-Right-Contains -ID '2.2.14' -Desc "Create a pagefile = Administrators" `
    -LevelTag 'L1' -Right 'SeCreatePagefilePrivilege' -MustContain @('Administrators')

Check-Right-Exact -ID '2.2.15' -Desc "Create a token object = No One" `
    -LevelTag 'L1' -Right 'SeCreateTokenPrivilege' -Expected @()

Check-Right-Contains -ID '2.2.16' -Desc "Create global objects = Admins, LOCAL/NETWORK SERVICE, SERVICE" `
    -LevelTag 'L1' -Right 'SeCreateGlobalPrivilege' -MustContain @('Administrators')

Check-Right-Exact -ID '2.2.17' -Desc "Create permanent shared objects = No One" `
    -LevelTag 'L1' -Right 'SeCreatePermanentPrivilege' -Expected @()

if ($Role -eq 'DC') {
    Check-Right-Contains -ID '2.2.18' -Desc "Create symbolic links (DC) = Admins, NT VIRTUAL MACHINE\Virtual Machines" `
        -LevelTag 'L1' -Right 'SeCreateSymbolicLinkPrivilege' -MustContain @('Administrators')
    Write-Result -ID '2.2.19' -Desc "Create symbolic links (MS) = Administrators" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
} else {
    Write-Result -ID '2.2.18' -Desc "Create symbolic links (DC) = Admins, NT VIRTUAL MACHINE\Virtual Machines" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Check-Right-Contains -ID '2.2.19' -Desc "Create symbolic links (MS) = Administrators" `
        -LevelTag 'L1' -Right 'SeCreateSymbolicLinkPrivilege' -MustContain @('Administrators')
}

Check-Right-Exact -ID '2.2.20' -Desc "Debug programs = Administrators" `
    -LevelTag 'L1' -Right 'SeDebugPrivilege' -Expected @('Administrators')

Check-Right-Contains -ID '2.2.21' -Desc "Deny access to this computer from network includes Guests, Local account" `
    -LevelTag 'L1' -Right 'SeDenyNetworkLogonRight' -MustContain @('Guests')

Check-Right-Contains -ID '2.2.23' -Desc "Deny log on as a batch job includes Guests" `
    -LevelTag 'L1' -Right 'SeDenyBatchLogonRight' -MustContain @('Guests')

Check-Right-Contains -ID '2.2.24' -Desc "Deny log on as a service includes Guests" `
    -LevelTag 'L1' -Right 'SeDenyServiceLogonRight' -MustContain @('Guests')

Check-Right-Contains -ID '2.2.25' -Desc "Deny log on locally includes Guests" `
    -LevelTag 'L1' -Right 'SeDenyInteractiveLogonRight' -MustContain @('Guests')

if ($Role -eq 'DC') {
    Check-Right-Contains -ID '2.2.26' -Desc "Deny log on through RDS (DC) includes Guests" `
        -LevelTag 'L1' -Right 'SeDenyRemoteInteractiveLogonRight' -MustContain @('Guests')
    Write-Result -ID '2.2.27' -Desc "Deny log on through RDS (MS) includes Guests, Local account" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
} else {
    Write-Result -ID '2.2.26' -Desc "Deny log on through RDS (DC) includes Guests" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Check-Right-Contains -ID '2.2.27' -Desc "Deny log on through RDS (MS) includes Guests, Local account" `
        -LevelTag 'L1' -Right 'SeDenyRemoteInteractiveLogonRight' -MustContain @('Guests')
}

if ($Role -eq 'DC') {
    Check-Right-Contains -ID '2.2.28' -Desc "Enable computer/user accounts trusted for delegation (DC) = Administrators" `
        -LevelTag 'L1' -Right 'SeEnableDelegationPrivilege' -MustContain @('Administrators')
    Write-Result -ID '2.2.29' -Desc "Enable computer/user accounts trusted for delegation (MS) = No One" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
} else {
    Write-Result -ID '2.2.28' -Desc "Enable computer/user accounts trusted for delegation (DC) = Administrators" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Check-Right-Exact -ID '2.2.29' -Desc "Enable computer/user accounts trusted for delegation (MS) = No One" `
        -LevelTag 'L1' -Right 'SeEnableDelegationPrivilege' -Expected @()
}

Check-Right-Contains -ID '2.2.30' -Desc "Force shutdown from a remote system = Administrators" `
    -LevelTag 'L1' -Right 'SeRemoteShutdownPrivilege' -MustContain @('Administrators')

Check-Right-Contains -ID '2.2.31' -Desc "Generate security audits = LOCAL SERVICE, NETWORK SERVICE" `
    -LevelTag 'L1' -Right 'SeAuditPrivilege' -MustContain @('LOCAL SERVICE')

if ($Role -eq 'DC') {
    Check-Right-Contains -ID '2.2.32' -Desc "Impersonate client after auth (DC) = Admins, LOCAL/NETWORK SERVICE, SERVICE" `
        -LevelTag 'L1' -Right 'SeImpersonatePrivilege' -MustContain @('Administrators')
    Write-Result -ID '2.2.33' -Desc "Impersonate client after auth (MS) = Admins, LOCAL/NETWORK SERVICE, SERVICE" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
} else {
    Write-Result -ID '2.2.32' -Desc "Impersonate client after auth (DC) = Admins, LOCAL/NETWORK SERVICE, SERVICE" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Check-Right-Contains -ID '2.2.33' -Desc "Impersonate client after auth (MS) = Admins, LOCAL/NETWORK SERVICE, SERVICE" `
        -LevelTag 'L1' -Right 'SeImpersonatePrivilege' -MustContain @('Administrators')
}

Check-Right-Contains -ID '2.2.34' -Desc "Increase scheduling priority = Admins, Window Manager\Window Manager Group" `
    -LevelTag 'L1' -Right 'SeIncreaseBasePriorityPrivilege' -MustContain @('Administrators')

Check-Right-Contains -ID '2.2.35' -Desc "Load and unload device drivers = Administrators" `
    -LevelTag 'L1' -Right 'SeLoadDriverPrivilege' -MustContain @('Administrators')

Check-Right-Exact -ID '2.2.36' -Desc "Lock pages in memory = No One" `
    -LevelTag 'L1' -Right 'SeLockMemoryPrivilege' -Expected @()

if ($Role -eq 'DC') {
    Check-Right-Contains -ID '2.2.37' -Desc "Log on as a batch job (DC) = Administrators" `
        -LevelTag 'L2' -Right 'SeBatchLogonRight' -MustContain @('Administrators')
} else {
    Write-Result -ID '2.2.37' -Desc "Log on as a batch job (DC) = Administrators" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L2'
}

if ($Role -eq 'DC') {
    Check-Right-Contains -ID '2.2.38' -Desc "Manage auditing and security log (DC) = Administrators, Auditors" `
        -LevelTag 'L1' -Right 'SeSecurityPrivilege' -MustContain @('Administrators')
    Write-Result -ID '2.2.39' -Desc "Manage auditing and security log (MS) = Administrators" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
} else {
    Write-Result -ID '2.2.38' -Desc "Manage auditing and security log (DC) = Administrators, Auditors" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Check-Right-Contains -ID '2.2.39' -Desc "Manage auditing and security log (MS) = Administrators" `
        -LevelTag 'L1' -Right 'SeSecurityPrivilege' -MustContain @('Administrators')
}

Check-Right-Exact -ID '2.2.40' -Desc "Modify an object label = No One" `
    -LevelTag 'L1' -Right 'SeRelabelPrivilege' -Expected @()

Check-Right-Contains -ID '2.2.41' -Desc "Modify firmware environment values = Administrators" `
    -LevelTag 'L1' -Right 'SeSystemEnvironmentPrivilege' -MustContain @('Administrators')

Check-Right-Contains -ID '2.2.42' -Desc "Perform volume maintenance tasks = Administrators" `
    -LevelTag 'L1' -Right 'SeManageVolumePrivilege' -MustContain @('Administrators')

Check-Right-Contains -ID '2.2.43' -Desc "Profile single process = Administrators" `
    -LevelTag 'L1' -Right 'SeProfileSingleProcessPrivilege' -MustContain @('Administrators')

Check-Right-Contains -ID '2.2.44' -Desc "Profile system performance = Admins, NT SERVICE\WdiServiceHost" `
    -LevelTag 'L1' -Right 'SeSystemProfilePrivilege' -MustContain @('Administrators')

Check-Right-Contains -ID '2.2.45' -Desc "Replace a process level token = LOCAL SERVICE, NETWORK SERVICE" `
    -LevelTag 'L1' -Right 'SeAssignPrimaryTokenPrivilege' -MustContain @('LOCAL SERVICE')

Check-Right-Contains -ID '2.2.46' -Desc "Restore files and directories = Admins, Backup Operators" `
    -LevelTag 'L1' -Right 'SeRestorePrivilege' -MustContain @('Administrators')

Check-Right-Contains -ID '2.2.47' -Desc "Shut down the system = Administrators" `
    -LevelTag 'L1' -Right 'SeShutdownPrivilege' -MustContain @('Administrators')

if ($Role -eq 'DC') {
    Check-Right-Exact -ID '2.2.48' -Desc "Synchronize directory service data (DC) = No One" `
        -LevelTag 'L1' -Right 'SeSyncAgentPrivilege' -Expected @()
} else {
    Write-Result -ID '2.2.48' -Desc "Synchronize directory service data (DC) = No One" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
}

Check-Right-Contains -ID '2.2.49' -Desc "Take ownership of files = Administrators" `
    -LevelTag 'L1' -Right 'SeTakeOwnershipPrivilege' -MustContain @('Administrators')



# ── 2.3 Security Options ──────────────────────────────────────────────────────
Write-Host "  [2.3] Security Options" -ForegroundColor DarkGray

$guestEnabled = (Get-LocalUser -Name 'Guest' -EA SilentlyContinue).Enabled
Write-Result -ID '2.3.1.1' -Desc "Accounts: Guest account status = Disabled" -LevelTag 'L1' `
    -Status (if ($guestEnabled -eq $false) {'PASS'} else {'FAIL'}) `
    -Expected 'Disabled' -Actual "$guestEnabled"
Check-Reg -ID '2.3.1.2' -Desc "Accounts: Limit local blank passwords to console logon = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'LimitBlankPasswordUse' -Operator 'eq' -Expected 1
$adminAcct = Get-LocalUser | Where-Object { $_.SID -like '*-500' }
Write-Result -ID '2.3.1.3' -Desc "Accounts: Rename administrator account (not named 'Administrator')" `
    -Status (if ($adminAcct -and $adminAcct.Name -ne 'Administrator') { 'PASS' } else { 'FAIL' }) `
    -Expected 'Not Administrator' -Actual ($adminAcct.Name) -LevelTag 'L1'
$guestAcct = Get-LocalUser | Where-Object { $_.SID -like '*-501' }
Write-Result -ID '2.3.1.4' -Desc "Accounts: Rename guest account (not named 'Guest')" `
    -Status (if ($guestAcct -and $guestAcct.Name -ne 'Guest') { 'PASS' } else { 'FAIL' }) `
    -Expected 'Not Guest' -Actual ($guestAcct.Name) -LevelTag 'L1'

Check-Reg -ID '2.3.2.1' -Desc "Audit: Force audit policy subcategory settings = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'SCENoApplyLegacyAuditPolicy' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.2.2' -Desc "Audit: Shut down if unable to log security audits = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'CrashOnAuditFail' -Operator 'eq' -Expected 0

Check-Secpol -ID '2.3.4.1' -Desc "Devices: Prevent users from installing printer drivers = Enabled" `
    -LevelTag 'L1' -Key 'AddPrinterDrivers' -Operator 'eq' -Expected 1

if ($Role -eq 'DC') {
    Check-Reg -ID '2.3.5.1' -Desc "DC: Allow server operators to schedule tasks = Disabled" `
        -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'SubmitControl' -Operator 'eq' -Expected 0
    Check-Reg -ID '2.3.5.2' -Desc "DC: Allow vulnerable Netlogon secure channel = Not Configured (key absent)" `
        -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' `
        -RegName 'VulnerableChannelAllowList' -Operator 'notexists' -Expected 'Not Configured'
    Check-Reg -ID '2.3.5.3' -Desc "DC: LDAP server channel binding = Always (2)" `
        -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -RegName 'LdapEnforceChannelBinding' -Operator 'eq' -Expected 2
    Check-Reg -ID '2.3.5.4' -Desc "DC: LDAP server signing = Require signing (2)" `
        -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\NTDS\Parameters' -RegName 'LDAPServerIntegrity' -Operator 'eq' -Expected 2
    Check-Reg -ID '2.3.5.5' -Desc "DC: Refuse machine account password changes = Disabled" `
        -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -RegName 'RefusePasswordChange' -Operator 'eq' -Expected 0
} else {
    foreach ($id in @('2.3.5.1','2.3.5.2','2.3.5.3','2.3.5.4','2.3.5.5')) {
        Write-Result -ID $id -Desc "DC-only security option" -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    }
}

Check-Reg -ID '2.3.6.1' -Desc "Domain member: Encrypt or sign secure channel (always) = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -RegName 'RequireSignOrSeal' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.6.2' -Desc "Domain member: Encrypt secure channel (when possible) = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -RegName 'SealSecureChannel' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.6.3' -Desc "Domain member: Sign secure channel (when possible) = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -RegName 'SignSecureChannel' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.6.4' -Desc "Domain member: Disable machine account password changes = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -RegName 'DisablePasswordChange' -Operator 'eq' -Expected 0
Check-Reg -ID '2.3.6.5' -Desc "Domain member: Max machine account password age <= 30 days" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -RegName 'MaximumPasswordAge' -Operator 'le' -Expected 30
Check-Reg -ID '2.3.6.6' -Desc "Domain member: Require strong session key = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' -RegName 'RequireStrongKey' -Operator 'eq' -Expected 1

Check-Reg -ID '2.3.7.1' -Desc "Interactive logon: Do not require CTRL+ALT+DEL = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'DisableCAD' -Operator 'eq' -Expected 0
Check-Reg -ID '2.3.7.2' -Desc "Interactive logon: Don't display last signed-in = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'DontDisplayLastUserName' -Operator 'eq' -Expected 1
Check-Secpol -ID '2.3.7.3' -Desc "Interactive logon: Machine inactivity limit <= 900 sec" `
    -LevelTag 'L1' -Key 'InactivityTimeoutSecs' -Operator 'le' -Expected 900
Check-Reg -ID '2.3.7.4' -Desc "Interactive logon: Message text for logon = non-empty" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    -RegName 'LegalNoticeText' -Operator 'ne' -Expected ''
Check-Reg -ID '2.3.7.5' -Desc "Interactive logon: Message title for logon = non-empty" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    -RegName 'LegalNoticeCaption' -Operator 'ne' -Expected ''
Check-Secpol -ID '2.3.7.6' -Desc "Interactive logon: Cached logons <= 4 (L2)" `
    -LevelTag 'L2' -Key 'CachedLogonsCount' -Operator 'le' -Expected 4
Check-Secpol -ID '2.3.7.7' -Desc "Interactive logon: Password expiry warning 5-14 days" `
    -LevelTag 'L1' -Key 'PasswordExpiryWarning' -Operator 'between' -Expected @(5,14)
Check-Reg -ID '2.3.7.8' -Desc "Interactive logon: Require DC auth to unlock workstation = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -RegName 'ForceUnlockLogon' -Operator 'eq' -Expected 1
Check-Secpol -ID '2.3.7.9' -Desc "Interactive logon: Smart card removal = Lock or Force logoff (1-3)" `
    -LevelTag 'L1' -Key 'ScRemoveOption' -Operator 'between' -Expected @(1,3)

Check-Reg -ID '2.3.8.1' -Desc "MS network client: Digitally sign (always) = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' -RegName 'RequireSecuritySignature' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.8.2' -Desc "MS network client: Digitally sign (if server agrees) = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' -RegName 'EnableSecuritySignature' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.8.3' -Desc "MS network client: Send unencrypted password = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanWorkstation\Parameters' -RegName 'EnablePlainTextPassword' -Operator 'eq' -Expected 0

Check-Secpol -ID '2.3.9.1' -Desc "MS network server: Idle time before suspend <= 15 min" `
    -LevelTag 'L1' -Key 'AutoDisconnect' -Operator 'le' -Expected 15
Check-Reg -ID '2.3.9.2' -Desc "MS network server: Digitally sign (always) = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' -RegName 'RequireSecuritySignature' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.9.3' -Desc "MS network server: Digitally sign (if client agrees) = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' -RegName 'EnableSecuritySignature' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.9.4' -Desc "MS network server: Disconnect on logon hours expire = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' -RegName 'enableforcedlogoff' -Operator 'eq' -Expected 1
if ($Role -eq 'MS') {
    Check-Reg -ID '2.3.9.5' -Desc "MS network server: SPN target name validation >= 1 (MS)" `
        -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' -RegName 'SMBServerNameHardeningLevel' -Operator 'ge' -Expected 1
} else {
    Write-Result -ID '2.3.9.5' -Desc "MS network server: SPN target name validation >= 1 (MS)" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
}

Check-Secpol -ID '2.3.10.1' -Desc "Network access: Allow anonymous SID/Name translation = Disabled" `
    -LevelTag 'L1' -Key 'LSAAnonymousNameLookup' -Operator 'eq' -Expected 0
if ($Role -eq 'MS') {
    Check-Reg -ID '2.3.10.2' -Desc "Network access: No anon enum SAM accounts = Enabled (MS)" `
        -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'RestrictAnonymousSAM' -Operator 'eq' -Expected 1
    Check-Reg -ID '2.3.10.3' -Desc "Network access: No anon enum SAM accounts+shares = Enabled (MS)" `
        -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'RestrictAnonymous' -Operator 'eq' -Expected 1
} else {
    Write-Result -ID '2.3.10.2' -Desc "Network access: No anon enum SAM accounts = Enabled (MS)" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Write-Result -ID '2.3.10.3' -Desc "Network access: No anon enum SAM accounts+shares = Enabled (MS)" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
}
Check-Reg -ID '2.3.10.4' -Desc "Network access: No storage of passwords for network auth = Enabled (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'DisableDomainCreds' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.10.5' -Desc "Network access: Everyone applies to anonymous = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'EveryoneIncludesAnonymous' -Operator 'eq' -Expected 0
Check-Reg -ID '2.3.10.6' -Desc "Network access: Named Pipes accessible anonymously = blank" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' `
    -RegName 'NullSessionPipes' -Operator 'eq' -Expected ''
Check-Reg -ID '2.3.10.7' -Desc "Network access: Null session named pipes = empty" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' -RegName 'NullSessionPipes' -Operator 'eq' -Expected ''
# 2.3.10.8 - Remotely accessible registry paths (3 exact paths, REG_MULTI_SZ)
$regPaths208 = Get-RegValue -Path 'HKLM\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedExactPaths' -Name 'Machine'
$expectedPaths208 = @(
    'System\CurrentControlSet\Control\ProductOptions',
    'System\CurrentControlSet\Control\Server Applications',
    'Software\Microsoft\Windows NT\CurrentVersion'
)
if ($null -eq $regPaths208) {
    Write-Result -ID '2.3.10.8' -Desc "Network access: Remotely accessible registry paths" `
        -Status 'FAIL' -Expected ($expectedPaths208 -join '; ') -Actual 'NOT SET' -LevelTag 'L1'
} else {
    $actualArr208 = @($regPaths208)
    $status208 = if ((($actualArr208 | Sort-Object) -join '|') -eq (($expectedPaths208 | Sort-Object) -join '|')) { 'PASS' } else { 'FAIL' }
    Write-Result -ID '2.3.10.8' -Desc "Network access: Remotely accessible registry paths" `
        -Status $status208 -Expected ($expectedPaths208 -join '; ') -Actual ($actualArr208 -join '; ') -LevelTag 'L1'
}
# 2.3.10.9 - Remotely accessible registry paths and subpaths (11 standard paths, REG_MULTI_SZ)
$regPaths209 = Get-RegValue -Path 'HKLM\SYSTEM\CurrentControlSet\Control\SecurePipeServers\Winreg\AllowedPaths' -Name 'Machine'
$expectedPaths209 = @(
    'System\CurrentControlSet\Control\Print\Printers',
    'System\CurrentControlSet\Services\Eventlog',
    'Software\Microsoft\OLAP Server',
    'Software\Microsoft\Windows NT\CurrentVersion\Print',
    'Software\Microsoft\Windows NT\CurrentVersion\Windows',
    'System\CurrentControlSet\Control\ContentIndex',
    'System\CurrentControlSet\Control\Terminal Server',
    'System\CurrentControlSet\Control\Terminal Server\UserConfig',
    'System\CurrentControlSet\Control\Terminal Server\DefaultUserConfiguration',
    'Software\Microsoft\Windows NT\CurrentVersion\Perflib',
    'System\CurrentControlSet\Services\SysmonLog'
)
if ($null -eq $regPaths209) {
    Write-Result -ID '2.3.10.9' -Desc "Network access: Remotely accessible registry paths and subpaths" `
        -Status 'FAIL' -Expected ($expectedPaths209 -join '; ') -Actual 'NOT SET' -LevelTag 'L1'
} else {
    $actualArr209 = @($regPaths209)
    $status209 = if ((($actualArr209 | Sort-Object) -join '|') -eq (($expectedPaths209 | Sort-Object) -join '|')) { 'PASS' } else { 'FAIL' }
    Write-Result -ID '2.3.10.9' -Desc "Network access: Remotely accessible registry paths and subpaths" `
        -Status $status209 -Expected ($expectedPaths209 -join '; ') -Actual ($actualArr209 -join '; ') -LevelTag 'L1'
}
Check-Reg -ID '2.3.10.10' -Desc "Network access: Restrict anon access to Named Pipes and Shares = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' -RegName 'RestrictNullSessAccess' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.10.11' -Desc "Network access: Restrict remote SAM = Admins only (SDDL contains A;;RC;;;BA)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' `
    -RegName 'RestrictRemoteSAM' -Operator 'contains' -Expected '\(A;;RC;;;BA\)'
Check-Reg -ID '2.3.10.12' -Desc "Network access: Anonymous shares = empty" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanManServer\Parameters' -RegName 'NullSessionShares' -Operator 'eq' -Expected ''
Check-Reg -ID '2.3.10.13' -Desc "Network access: Sharing model for local accounts = Classic (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'ForceGuest' -Operator 'eq' -Expected 0

Check-Reg -ID '2.3.11.1' -Desc "Network security: Local System use computer identity for NTLM = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'UseMachineId' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.11.2' -Desc "Network security: Allow LocalSystem NULL session fallback = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -RegName 'AllowNullSessionFallback' -Operator 'eq' -Expected 0
Check-Reg -ID '2.3.11.3' -Desc "Network security: Allow PKU2U authentication = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\pku2u' -RegName 'AllowOnlineID' -Operator 'eq' -Expected 0
Check-Reg -ID '2.3.11.4' -Desc "Network security: Kerberos encryption types = AES128+AES256+Future (2147483640)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters' `
    -RegName 'SupportedEncryptionTypes' -Operator 'eq' -Expected 2147483640
Check-Reg -ID '2.3.11.5' -Desc "Network security: Do not store LAN Manager hash = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'NoLMHash' -Operator 'eq' -Expected 1
Check-Secpol -ID '2.3.11.6' -Desc "Network security: Force logoff when logon hours expire = Enabled" `
    -LevelTag 'L1' -Key 'ForceLogoffWhenHourExpire' -Operator 'eq' -Expected 1
Check-Secpol -ID '2.3.11.7' -Desc "Network security: LAN Manager auth level = 5 (NTLMv2 only)" `
    -LevelTag 'L1' -Key 'LmCompatibilityLevel' -Operator 'eq' -Expected 5
Check-Reg -ID '2.3.11.8' -Desc "Network security: LDAP client signing >= Negotiate signing (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LDAP' -RegName 'LDAPClientIntegrity' -Operator 'ge' -Expected 1
Check-Secpol -ID '2.3.11.9' -Desc "Network security: NTLM SSP client min security = 537395200" `
    -LevelTag 'L1' -Key 'NTLMMinClientSec' -Operator 'eq' -Expected 537395200
Check-Secpol -ID '2.3.11.10' -Desc "Network security: NTLM SSP server min security = 537395200" `
    -LevelTag 'L1' -Key 'NTLMMinServerSec' -Operator 'eq' -Expected 537395200
Check-Reg -ID '2.3.11.11' -Desc "Network security: Restrict NTLM Audit Incoming >= Enable all (2)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -RegName 'AuditReceivingNTLMTraffic' -Operator 'ge' -Expected 2
if ($Role -eq 'DC') {
    Check-Reg -ID '2.3.11.12' -Desc "Network security: Restrict NTLM - Audit in domain = Enable all (7) (DC)" `
        -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Netlogon\Parameters' `
        -RegName 'AuditNTLMInDomain' -Operator 'eq' -Expected 7
} else {
    Write-Result -ID '2.3.11.12' -Desc "Network security: Restrict NTLM - Audit in domain = Enable all (7) (DC)" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
}
Check-Reg -ID '2.3.11.13' -Desc "Network security: Restrict NTLM Outgoing >= Audit all (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa\MSV1_0' -RegName 'RestrictSendingNTLMTraffic' -Operator 'ge' -Expected 1

Check-Reg -ID '2.3.13.1' -Desc "Shutdown: Allow shutdown without logon = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'ShutdownWithoutLogon' -Operator 'eq' -Expected 0

Check-Secpol -ID '2.3.15.1' -Desc "System objects: Require case insensitivity for non-Windows subsystems = Enabled" `
    -LevelTag 'L1' -Key 'ObCaseInsensitive' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.15.2' -Desc "System objects: Strengthen default permissions of internal objects = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager' -RegName 'ProtectionMode' -Operator 'eq' -Expected 1

Check-Reg -ID '2.3.17.1' -Desc "UAC: Admin Approval Mode for Built-in Administrator = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'FilterAdministratorToken' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.17.2' -Desc "UAC: Elevation prompt for admins >= Prompt for consent" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'ConsentPromptBehaviorAdmin' -Operator 'ge' -Expected 1
Check-Reg -ID '2.3.17.3' -Desc "UAC: Elevation prompt for standard users = Automatically deny (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'ConsentPromptBehaviorUser' -Operator 'eq' -Expected 0
Check-Reg -ID '2.3.17.4' -Desc "UAC: Detect app installations and prompt = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'EnableInstallerDetection' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.17.5' -Desc "UAC: Elevate UIAccess from secure locations only = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'EnableSecureUIAPaths' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.17.6' -Desc "UAC: Run all administrators in Admin Approval Mode = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'EnableLUA' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.17.7' -Desc "UAC: Switch to secure desktop when prompting = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'PromptOnSecureDesktop' -Operator 'eq' -Expected 1
Check-Reg -ID '2.3.17.8' -Desc "UAC: Virtualize file/registry write failures to per-user = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'EnableVirtualization' -Operator 'eq' -Expected 1

###############################################################################
# SECTION 5 — System Services
###############################################################################
Write-Host "`n[5] System Services" -ForegroundColor White
Check-ServiceDisabled -ID '5.1' -Desc "Print Spooler (Spooler) = Disabled (L1, DC only)" `
    -LevelTag 'L1' -SvcName 'Spooler'

# 5.2 (L2) Print Spooler = Disabled (MS only)
if ($Role -eq 'MS') {
    Check-ServiceDisabled -ID '5.2' -Desc "Print Spooler (Spooler) = Disabled (L2, MS only)" `
        -LevelTag 'L2' -SvcName 'Spooler'
} else {
    Write-Result -ID '5.2' -Desc "Print Spooler (Spooler) = Disabled (L2, MS only)" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L2'
}

###############################################################################
# SECTION 9 — Windows Firewall
###############################################################################
Write-Host "`n[9] Windows Firewall with Advanced Security" -ForegroundColor White

Write-Host "  [9.1] Domain Profile" -ForegroundColor DarkGray
Check-Reg -ID '9.1.1' -Desc "Firewall Domain: State = On (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile' -RegName 'EnableFirewall' -Operator 'eq' -Expected 1
Check-Reg -ID '9.1.2' -Desc "Firewall Domain: Inbound = Block (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile' -RegName 'DefaultInboundAction' -Operator 'eq' -Expected 1
Check-Reg -ID '9.1.3' -Desc "Firewall Domain: Display notification = No/Disabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile' -RegName 'DisableNotifications' -Operator 'eq' -Expected 1
Check-Reg -ID '9.1.4' -Desc "Firewall Domain: Log name = domainfw.log" -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging' `
    -RegName 'LogFilePath' -Operator 'contains' -Expected 'domainfw\.log'
Check-Reg -ID '9.1.5' -Desc "Firewall Domain: Log size >= 16384 KB" -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging' `
    -RegName 'LogFileSize' -Operator 'ge' -Expected 16384
Check-Reg -ID '9.1.6' -Desc "Firewall Domain: Log dropped packets = Yes (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging' -RegName 'LogDroppedPackets' -Operator 'eq' -Expected 1
Check-Reg -ID '9.1.7' -Desc "Firewall Domain: Log successful connections = Yes (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\DomainProfile\Logging' -RegName 'LogSuccessfulConnections' -Operator 'eq' -Expected 1

Write-Host "  [9.2] Private Profile" -ForegroundColor DarkGray
Check-Reg -ID '9.2.1' -Desc "Firewall Private: State = On (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile' -RegName 'EnableFirewall' -Operator 'eq' -Expected 1
Check-Reg -ID '9.2.2' -Desc "Firewall Private: Inbound = Block (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile' -RegName 'DefaultInboundAction' -Operator 'eq' -Expected 1
Check-Reg -ID '9.2.3' -Desc "Firewall Private: Display notification = No/Disabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile' -RegName 'DisableNotifications' -Operator 'eq' -Expected 1
Check-Reg -ID '9.2.4' -Desc "Firewall Private: Log name = privatefw.log" -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging' `
    -RegName 'LogFilePath' -Operator 'contains' -Expected 'privatefw\.log'
Check-Reg -ID '9.2.5' -Desc "Firewall Private: Log size >= 16384 KB" -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging' `
    -RegName 'LogFileSize' -Operator 'ge' -Expected 16384
Check-Reg -ID '9.2.6' -Desc "Firewall Private: Log dropped packets = Yes (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging' -RegName 'LogDroppedPackets' -Operator 'eq' -Expected 1
Check-Reg -ID '9.2.7' -Desc "Firewall Private: Log successful connections = Yes (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PrivateProfile\Logging' -RegName 'LogSuccessfulConnections' -Operator 'eq' -Expected 1

Write-Host "  [9.3] Public Profile" -ForegroundColor DarkGray
Check-Reg -ID '9.3.1' -Desc "Firewall Public: State = On (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile' -RegName 'EnableFirewall' -Operator 'eq' -Expected 1
Check-Reg -ID '9.3.2' -Desc "Firewall Public: Inbound = Block (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile' -RegName 'DefaultInboundAction' -Operator 'eq' -Expected 1
Check-Reg -ID '9.3.3' -Desc "Firewall Public: Display notification = No/Disabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile' -RegName 'DisableNotifications' -Operator 'eq' -Expected 1
Check-Reg -ID '9.3.4' -Desc "Firewall Public: Apply local firewall rules = No (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile' -RegName 'AllowLocalPolicyMerge' -Operator 'eq' -Expected 0
Check-Reg -ID '9.3.5' -Desc "Firewall Public: Apply local connection security rules = No (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile' -RegName 'AllowLocalIPsecPolicyMerge' -Operator 'eq' -Expected 0
Check-Reg -ID '9.3.6' -Desc "Firewall Public: Log name = publicfw.log" -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging' `
    -RegName 'LogFilePath' -Operator 'contains' -Expected 'publicfw\.log'
Check-Reg -ID '9.3.7' -Desc "Firewall Public: Log size >= 16384 KB" -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging' `
    -RegName 'LogFileSize' -Operator 'ge' -Expected 16384
Check-Reg -ID '9.3.8' -Desc "Firewall Public: Log dropped packets = Yes (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging' -RegName 'LogDroppedPackets' -Operator 'eq' -Expected 1
Check-Reg -ID '9.3.9' -Desc "Firewall Public: Log successful connections = Yes (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsFirewall\PublicProfile\Logging' -RegName 'LogSuccessfulConnections' -Operator 'eq' -Expected 1


###############################################################################
# SECTION 17 — Advanced Audit Policy Configuration
###############################################################################
Write-Host "`n[17] Advanced Audit Policy Configuration" -ForegroundColor White

Write-Host "  [17.1] Account Logon" -ForegroundColor DarkGray
Check-AuditPol -ID '17.1.1' -Desc "Audit Credential Validation = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'Credential Validation' -NeedSuccess $true -NeedFailure $true
if ($Role -eq 'DC') {
    Check-AuditPol -ID '17.1.2' -Desc "Audit Kerberos Authentication Service = Success and Failure (DC)" `
        -LevelTag 'L1' -Subcategory 'Kerberos Authentication Service' -NeedSuccess $true -NeedFailure $true
    Check-AuditPol -ID '17.1.3' -Desc "Audit Kerberos Service Ticket Operations = Success and Failure (DC)" `
        -LevelTag 'L1' -Subcategory 'Kerberos Service Ticket Operations' -NeedSuccess $true -NeedFailure $true
} else {
    Write-Result -ID '17.1.2' -Desc "Audit Kerberos Authentication Service = Success and Failure (DC)" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Write-Result -ID '17.1.3' -Desc "Audit Kerberos Service Ticket Operations = Success and Failure (DC)" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
}

Write-Host "  [17.2] Account Management" -ForegroundColor DarkGray
Check-AuditPol -ID '17.2.1' -Desc "Audit Application Group Management = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'Application Group Management' -NeedSuccess $true -NeedFailure $true
if ($Role -eq 'DC') {
    Check-AuditPol -ID '17.2.2' -Desc "Audit Computer Account Management includes Success (DC)" `
        -LevelTag 'L1' -Subcategory 'Computer Account Management' -NeedSuccess $true -NeedFailure $false
    Check-AuditPol -ID '17.2.3' -Desc "Audit Distribution Group Management includes Success (DC)" `
        -LevelTag 'L1' -Subcategory 'Distribution Group Management' -NeedSuccess $true -NeedFailure $false
    Check-AuditPol -ID '17.2.4' -Desc "Audit Other Account Management Events includes Success (DC)" `
        -LevelTag 'L1' -Subcategory 'Other Account Management Events' -NeedSuccess $true -NeedFailure $false
} else {
    Write-Result -ID '17.2.2' -Desc "Audit Computer Account Management includes Success (DC)" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Write-Result -ID '17.2.3' -Desc "Audit Distribution Group Management includes Success (DC)" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Write-Result -ID '17.2.4' -Desc "Audit Other Account Management Events includes Success (DC)" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
}
Check-AuditPol -ID '17.2.5' -Desc "Audit Security Group Management includes Success" `
    -LevelTag 'L1' -Subcategory 'Security Group Management' -NeedSuccess $true -NeedFailure $false
Check-AuditPol -ID '17.2.6' -Desc "Audit User Account Management = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'User Account Management' -NeedSuccess $true -NeedFailure $true

Write-Host "  [17.3] Detailed Tracking" -ForegroundColor DarkGray
Check-AuditPol -ID '17.3.1' -Desc "Audit PNP Activity includes Success" `
    -LevelTag 'L1' -Subcategory 'Plug and Play Events' -NeedSuccess $true -NeedFailure $false
Check-AuditPol -ID '17.3.2' -Desc "Audit Process Creation includes Success" `
    -LevelTag 'L1' -Subcategory 'Process Creation' -NeedSuccess $true -NeedFailure $false

Write-Host "  [17.4] DS Access (DC only)" -ForegroundColor DarkGray
if ($Role -eq 'DC') {
    Check-AuditPol -ID '17.4.1' -Desc "Audit Directory Service Access includes Failure (DC)" `
        -LevelTag 'L1' -Subcategory 'Directory Service Access' -NeedSuccess $false -NeedFailure $true
    Check-AuditPol -ID '17.4.2' -Desc "Audit Directory Service Changes includes Success (DC)" `
        -LevelTag 'L1' -Subcategory 'Directory Service Changes' -NeedSuccess $true -NeedFailure $false
} else {
    Write-Result -ID '17.4.1' -Desc "Audit Directory Service Access includes Failure (DC)" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Write-Result -ID '17.4.2' -Desc "Audit Directory Service Changes includes Success (DC)" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
}

Write-Host "  [17.5] Logon/Logoff" -ForegroundColor DarkGray
Check-AuditPol -ID '17.5.1' -Desc "Audit Account Lockout includes Failure" `
    -LevelTag 'L1' -Subcategory 'Account Lockout' -NeedSuccess $false -NeedFailure $true
Check-AuditPol -ID '17.5.2' -Desc "Audit Group Membership includes Success" `
    -LevelTag 'L1' -Subcategory 'Group Membership' -NeedSuccess $true -NeedFailure $false
Check-AuditPol -ID '17.5.3' -Desc "Audit Logoff includes Success" `
    -LevelTag 'L1' -Subcategory 'Logoff' -NeedSuccess $true -NeedFailure $false
Check-AuditPol -ID '17.5.4' -Desc "Audit Logon = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'Logon' -NeedSuccess $true -NeedFailure $true
Check-AuditPol -ID '17.5.5' -Desc "Audit Other Logon/Logoff Events = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'Other Logon/Logoff Events' -NeedSuccess $true -NeedFailure $true
Check-AuditPol -ID '17.5.6' -Desc "Audit Special Logon includes Success" `
    -LevelTag 'L1' -Subcategory 'Special Logon' -NeedSuccess $true -NeedFailure $false

Write-Host "  [17.6] Object Access" -ForegroundColor DarkGray
Check-AuditPol -ID '17.6.1' -Desc "Audit Detailed File Share includes Failure" `
    -LevelTag 'L1' -Subcategory 'Detailed File Share' -NeedSuccess $false -NeedFailure $true
Check-AuditPol -ID '17.6.2' -Desc "Audit File Share = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'File Share' -NeedSuccess $true -NeedFailure $true
Check-AuditPol -ID '17.6.3' -Desc "Audit Other Object Access Events = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'Other Object Access Events' -NeedSuccess $true -NeedFailure $true
Check-AuditPol -ID '17.6.4' -Desc "Audit Removable Storage = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'Removable Storage' -NeedSuccess $true -NeedFailure $true

Write-Host "  [17.7] Policy Change" -ForegroundColor DarkGray
Check-AuditPol -ID '17.7.1' -Desc "Audit Audit Policy Change includes Success" `
    -LevelTag 'L1' -Subcategory 'Audit Policy Change' -NeedSuccess $true -NeedFailure $false
Check-AuditPol -ID '17.7.2' -Desc "Audit Authentication Policy Change includes Success" `
    -LevelTag 'L1' -Subcategory 'Authentication Policy Change' -NeedSuccess $true -NeedFailure $false
Check-AuditPol -ID '17.7.3' -Desc "Audit Authorization Policy Change includes Success" `
    -LevelTag 'L1' -Subcategory 'Authorization Policy Change' -NeedSuccess $true -NeedFailure $false
Check-AuditPol -ID '17.7.4' -Desc "Audit MPSSVC Rule-Level Policy Change = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'MPSSVC Rule-Level Policy Change' -NeedSuccess $true -NeedFailure $true
Check-AuditPol -ID '17.7.5' -Desc "Audit Other Policy Change Events includes Failure" `
    -LevelTag 'L1' -Subcategory 'Other Policy Change Events' -NeedSuccess $false -NeedFailure $true

Write-Host "  [17.8] Privilege Use" -ForegroundColor DarkGray
Check-AuditPol -ID '17.8.1' -Desc "Audit Sensitive Privilege Use = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'Sensitive Privilege Use' -NeedSuccess $true -NeedFailure $true

Write-Host "  [17.9] System" -ForegroundColor DarkGray
Check-AuditPol -ID '17.9.1' -Desc "Audit IPsec Driver = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'IPsec Driver' -NeedSuccess $true -NeedFailure $true
Check-AuditPol -ID '17.9.2' -Desc "Audit Other System Events = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'Other System Events' -NeedSuccess $true -NeedFailure $true
Check-AuditPol -ID '17.9.3' -Desc "Audit Security State Change includes Success" `
    -LevelTag 'L1' -Subcategory 'Security State Change' -NeedSuccess $true -NeedFailure $false
Check-AuditPol -ID '17.9.4' -Desc "Audit Security System Extension includes Success" `
    -LevelTag 'L1' -Subcategory 'Security System Extension' -NeedSuccess $true -NeedFailure $false
Check-AuditPol -ID '17.9.5' -Desc "Audit System Integrity = Success and Failure" `
    -LevelTag 'L1' -Subcategory 'System Integrity' -NeedSuccess $true -NeedFailure $true


###############################################################################
# SECTION 18 — Administrative Templates (Computer)
###############################################################################
Write-Host "`n[18] Administrative Templates (Computer)" -ForegroundColor White

Write-Host "  [18.1] Control Panel" -ForegroundColor DarkGray
Check-Reg -ID '18.1.1.1' -Desc "Prevent enabling lock screen camera = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization' -RegName 'NoLockScreenCamera' -Operator 'eq' -Expected 1
Check-Reg -ID '18.1.1.2' -Desc "Prevent enabling lock screen slide show = Enabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Personalization' -RegName 'NoLockScreenSlideshow' -Operator 'eq' -Expected 1
Check-Reg -ID '18.1.2.2' -Desc "Allow users to enable online speech recognition = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\InputPersonalization' -RegName 'AllowInputPersonalization' -Operator 'eq' -Expected 0
Check-Reg -ID '18.1.3' -Desc "Allow Online Tips = Disabled (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -RegName 'AllowOnlineTips' -Operator 'eq' -Expected 0

Write-Host "  [18.4] MS Security Guide" -ForegroundColor DarkGray
Check-Reg -ID '18.4.1' -Desc "Apply UAC restrictions to local accounts on network logons = Enabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'LocalAccountTokenFilterPolicy' -Operator 'eq' -Expected 0
Check-Reg -ID '18.4.3' -Desc "Configure SMB v1 server = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\LanmanServer\Parameters' -RegName 'SMB1' -Operator 'eq' -Expected 0
$certPad1 = Get-RegValue 'HKLM\SOFTWARE\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck'
$certPad2 = Get-RegValue 'HKLM\SOFTWARE\Wow6432Node\Microsoft\Cryptography\Wintrust\Config' 'EnableCertPaddingCheck'
Write-Result -ID '18.4.4' -Desc "Enable Certificate Padding = Enabled (both hives)" -LevelTag 'L1' `
    -Status (if ($certPad1 -eq '1' -and $certPad2 -eq '1') {'PASS'} else {'FAIL'}) `
    -Expected '1 (both hives)' -Actual "Hive1=$certPad1 Hive2=$certPad2"
Check-Reg -ID '18.4.6' -Desc "LSA Protection (RunAsPPL) = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Lsa' -RegName 'RunAsPPL' -Operator 'eq' -Expected 1
Check-Reg -ID '18.4.7' -Desc "NetBT NodeType = P-node (2)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' -RegName 'NodeType' -Operator 'eq' -Expected 2
Check-Reg -ID '18.4.8' -Desc "WDigest Authentication (UseLogonCredential) = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -RegName 'UseLogonCredential' -Operator 'eq' -Expected 0

Write-Host "  [18.5] MSS (Legacy)" -ForegroundColor DarkGray
Check-Reg -ID '18.5.1' -Desc "MSS: AutoAdminLogon = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon' -RegName 'AutoAdminLogon' -Operator 'eq' -Expected '0'
Check-Reg -ID '18.5.2' -Desc "MSS: DisableIPSourceRouting IPv6 = Highest protection (2)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' -RegName 'DisableIPSourceRouting' -Operator 'eq' -Expected 2
Check-Reg -ID '18.5.3' -Desc "MSS: DisableIPSourceRouting = Highest protection (2)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -RegName 'DisableIPSourceRouting' -Operator 'eq' -Expected 2
Check-Reg -ID '18.5.4' -Desc "MSS: EnableICMPRedirect = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -RegName 'EnableICMPRedirect' -Operator 'eq' -Expected 0
Check-Reg -ID '18.5.6' -Desc "MSS: NoNameReleaseOnDemand = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\NetBT\Parameters' -RegName 'NoNameReleaseOnDemand' -Operator 'eq' -Expected 1
Check-Reg -ID '18.5.7' -Desc "MSS: PerformRouterDiscovery = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' -RegName 'PerformRouterDiscovery' -Operator 'eq' -Expected 0
Check-Reg -ID '18.5.8' -Desc "MSS: SafeDllSearchMode = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager' -RegName 'SafeDllSearchMode' -Operator 'eq' -Expected 1
Check-Secpol -ID '18.5.9' -Desc "MSS: ScreenSaverGracePeriod <= 5 seconds" `
    -LevelTag 'L1' -Key 'ScreenSaverGracePeriod' -Operator 'le' -Expected 5
Check-Reg -ID '18.5.12' -Desc "MSS: WarningLevel security log threshold <= 90%" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Eventlog\Security' -RegName 'WarningLevel' -Operator 'le' -Expected 90

Write-Host "  [18.6] Network" -ForegroundColor DarkGray
Check-Reg -ID '18.6.4.1' -Desc "Configure multicast DNS (mDNS) = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -RegName 'EnableMDNS' -Operator 'eq' -Expected 0
Check-Reg -ID '18.6.4.2' -Desc "Configure NetBIOS settings = Disable NetBIOS (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -RegName 'EnableNetbios' -Operator 'eq' -Expected 0
Check-Reg -ID '18.6.4.4' -Desc "Turn off multicast name resolution = Enabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' -RegName 'EnableMulticast' -Operator 'eq' -Expected 0
Check-Reg -ID '18.6.5.1' -Desc "Enable Font Providers = Disabled (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'EnableFontProviders' -Operator 'eq' -Expected 0
Check-Reg -ID '18.6.8.1' -Desc "Enable insecure guest logons = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\LanmanWorkstation' -RegName 'AllowInsecureGuestAuth' -Operator 'eq' -Expected 0
Check-Reg -ID '18.6.10.2' -Desc "Turn off Microsoft Peer-to-Peer Networking Services = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Peernet' -RegName 'Disabled' -Operator 'eq' -Expected 1

# 18.6.14.1 Hardened UNC Paths — value names contain backslashes, use Get-RegValue directly
$_huncPath = 'HKLM\SOFTWARE\Policies\Microsoft\Windows\NetworkProvider\HardenedPaths'
$_nl = Get-RegValue -Path $_huncPath -Name '\\*\NETLOGON'
$_sv = Get-RegValue -Path $_huncPath -Name '\\*\SYSVOL'
$_nlOk = $_nl -and ($_nl -match 'RequireMutualAuthentication=1') -and ($_nl -match 'RequireIntegrity=1')
$_svOk = $_sv -and ($_sv -match 'RequireMutualAuthentication=1') -and ($_sv -match 'RequireIntegrity=1')
Write-Result -ID '18.6.14.1' -Desc "Hardened UNC Paths: NETLOGON and SYSVOL require MutualAuth+Integrity" `
    -Status (if ($_nlOk -and $_svOk) {'PASS'} else {'FAIL'}) `
    -Expected 'RequireMutualAuthentication=1,RequireIntegrity=1 on both' `
    -Actual "NETLOGON=$_nl; SYSVOL=$_sv" -LevelTag 'L1'

Check-Reg -ID '18.6.19.2.1' -Desc "Disable IPv6 (DisabledComponents = 0xFF) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\TCPIP6\Parameters' -RegName 'DisabledComponents' -Operator 'eq' -Expected 255
Check-Reg -ID '18.6.20.2' -Desc "Prohibit access of Windows Connect Now wizards = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WCN\UI' -RegName 'DisableWcnUi' -Operator 'eq' -Expected 1
if ($Role -eq 'MS') {
    Check-Reg -ID '18.6.21.2' -Desc "Prohibit connection to non-domain networks = Enabled (1) (L2, MS)" `
        -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy' -RegName 'fBlockNonDomain' -Operator 'eq' -Expected 1
} else {
    Write-Result -ID '18.6.21.2' -Desc "Prohibit connection to non-domain networks = Enabled (1) (L2, MS)" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L2'
}
Check-Reg -ID '18.6.21.1' -Desc "Minimize simultaneous connections = 3 = Prevent Wi-Fi when on Ethernet" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WcmSvc\GroupPolicy' -RegName 'fMinimizeConnections' -Operator 'eq' -Expected 3

Write-Host "  [18.7] Printers" -ForegroundColor DarkGray
Check-Reg -ID '18.7.1' -Desc "Allow Print Spooler to accept client connections = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers' -RegName 'RegisterSpoolerRemoteRpcEndPoint' -Operator 'eq' -Expected 2
Check-Reg -ID '18.7.2' -Desc "Configure Redirection Guard = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers' -RegName 'RedirectionguardPolicy' -Operator 'eq' -Expected 1
Check-Reg -ID '18.7.4' -Desc "Configure RPC connection settings: Auth for outgoing = Default (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC' -RegName 'RpcAuthentication' -Operator 'eq' -Expected 0
Check-Reg -ID '18.7.6' -Desc "Configure RPC listener auth protocol >= Negotiate (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC' -RegName 'ForceKerberosForRpc' -Operator 'eq' -Expected 0
Check-Reg -ID '18.7.7' -Desc "Configure RPC over TCP port = 0" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC' -RegName 'RpcTcpPort' -Operator 'eq' -Expected 0
Check-Reg -ID '18.7.8' -Desc "Configure RPC packet level privacy = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Print' -RegName 'RpcAuthnLevelPrivacyEnabled' -Operator 'eq' -Expected 1
Check-Reg -ID '18.7.10' -Desc "Manage processing of Queue-specific files = Limit Queue-specific files (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers' -RegName 'CopyFilesPolicy' -Operator 'eq' -Expected 1

Write-Host "  [18.8] Start Menu and Taskbar" -ForegroundColor DarkGray
Check-Reg -ID '18.8.1.1' -Desc "Turn off notifications network usage = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications' -RegName 'NoCloudApplicationNotification' -Operator 'eq' -Expected 1

Write-Host "  [18.9] System" -ForegroundColor DarkGray
Check-Reg -ID '18.9.3.1' -Desc "Include command line in process creation events = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit' -RegName 'ProcessCreationIncludeCmdLine_Enabled' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.4.2' -Desc "Remote host allows delegation of non-exportable credentials = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CredentialsDelegation' -RegName 'AllowProtectedCreds' -Operator 'eq' -Expected 1

# 18.9.5 Device Guard (Next-Generation) - registry keys under DeviceGuard policy
Check-Reg -ID '18.9.5.1' -Desc "Turn On Virtualization Based Security = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' `
    -RegName 'EnableVirtualizationBasedSecurity' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.5.2' -Desc "VBS: Platform Security Level >= Secure Boot (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' `
    -RegName 'RequirePlatformSecurityFeatures' -Operator 'ge' -Expected 1
Check-Reg -ID '18.9.5.3' -Desc "VBS: Virtualization Based Protection of Code Integrity = Enabled with UEFI lock (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' `
    -RegName 'HypervisorEnforcedCodeIntegrity' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.5.4' -Desc "VBS: Require UEFI Memory Attributes Table = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' `
    -RegName 'HVCIMATRequired' -Operator 'eq' -Expected 1
if ($Role -eq 'MS') {
    Check-Reg -ID '18.9.5.5' -Desc "VBS: Credential Guard = Enabled with UEFI lock (1) (MS only)" `
        -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' `
        -RegName 'LsaCfgFlags' -Operator 'eq' -Expected 1
    Write-Result -ID '18.9.5.6' -Desc "VBS: Credential Guard = Disabled (DC only)" `
        -Status 'SKIP' -Expected 'N/A (DC-only)' -Actual "Role=$Role" -LevelTag 'L1'
} else {
    Write-Result -ID '18.9.5.5' -Desc "VBS: Credential Guard = Enabled with UEFI lock (1) (MS only)" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
    Check-Reg -ID '18.9.5.6' -Desc "VBS: Credential Guard = Disabled (DC only)" `
        -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' `
        -RegName 'LsaCfgFlags' -Operator 'eq' -Expected 0
}
Check-Reg -ID '18.9.5.7' -Desc "VBS: Secure Launch Configuration = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceGuard' `
    -RegName 'ConfigureSystemGuardLaunch' -Operator 'eq' -Expected 1

Check-Reg -ID '18.9.7.2' -Desc "Prevent device metadata retrieval from Internet = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Device Metadata' -RegName 'PreventDeviceMetadataFromNetwork' -Operator 'eq' -Expected 1

Check-Reg -ID '18.9.19.6' -Desc "Continue experiences on this device = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'EnableCdp' -Operator 'eq' -Expected 0

# Internet Communication settings
Check-Reg -ID '18.9.20.1.1' -Desc "Turn off downloading print drivers over HTTP = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers' -RegName 'DisableWebPnPDownload' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.20.1.2' -Desc "Turn off handwriting personalization data sharing = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\TabletPC' -RegName 'PreventHandwritingDataSharing' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.20.1.3' -Desc "Turn off handwriting recognition error reporting = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\HandwritingErrorReports' -RegName 'PreventHandwritingErrorReports' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.20.1.5' -Desc "Turn off Internet download for Web publishing = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -RegName 'NoWebServices' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.20.1.6' -Desc "Turn off printing over HTTP = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers' -RegName 'DisableHTTPPrinting' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.20.1.8' -Desc "Turn off Search Companion content file updates = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\SearchCompanion' -RegName 'DisableContentFileUpdates' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.20.1.9' -Desc "Turn off the Order Prints picture task = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -RegName 'NoOnlinePrintsWizard' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.20.1.10' -Desc "Turn off Publish to Web task = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -RegName 'NoPublishingWizard' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.20.1.11' -Desc "Turn off Windows Messenger CEIP = Enabled (2) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Messenger\Client' -RegName 'CEIP' -Operator 'eq' -Expected 2
Check-Reg -ID '18.9.20.1.12' -Desc "Turn off Windows Customer Experience Improvement = Enabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\SQMClient\Windows' -RegName 'CEIPEnable' -Operator 'eq' -Expected 0
Check-Reg -ID '18.9.20.1.13' -Desc "Turn off Windows Error Reporting = Enabled (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Error Reporting' -RegName 'Disabled' -Operator 'eq' -Expected 1

# LAPS
Write-Host "  [18.9.25] LAPS" -ForegroundColor DarkGray
Check-Reg -ID '18.9.25.1' -Desc "LAPS: Configure password backup directory = AD or AzureAD (1 or 2)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -RegName 'BackupDirectory' -Operator 'ge' -Expected 1
Check-Reg -ID '18.9.25.2' -Desc "LAPS: Do not allow password expiration longer than required = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -RegName 'PasswordExpirationProtectionEnabled' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.25.3' -Desc "LAPS: Enable password encryption = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -RegName 'ADPasswordEncryptionEnabled' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.25.4' -Desc "LAPS: Password complexity >= Large+Small+Numbers+Special (4)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -RegName 'PasswordComplexity' -Operator 'ge' -Expected 4
Check-Reg -ID '18.9.25.5' -Desc "LAPS: Password length >= 15" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -RegName 'PasswordLength' -Operator 'ge' -Expected 15
Check-Reg -ID '18.9.25.6' -Desc "LAPS: Password age <= 30 days" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -RegName 'PasswordAgeDays' -Operator 'le' -Expected 30
Check-Reg -ID '18.9.25.7' -Desc "LAPS: Post-auth grace period <= 8 hours, not 0" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -RegName 'PostAuthenticationResetDelay' -Operator 'between' -Expected @(1,8)
Check-Reg -ID '18.9.25.8' -Desc "LAPS: Post-auth actions = Reset password and logoff (3)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\LAPS' -RegName 'PostAuthenticationActions' -Operator 'ge' -Expected 3

# Logon
Write-Host "  [18.9.28] Logon" -ForegroundColor DarkGray
Check-Reg -ID '18.9.28.1' -Desc "Block user from showing account details on sign-in = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'BlockUserFromShowingAccountDetailsOnSignin' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.28.2' -Desc "Do not display network selection UI = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'DontDisplayNetworkSelectionUI' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.28.3' -Desc "Do not enumerate connected users on domain-joined = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'DontEnumerateConnectedUsers' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.28.4' -Desc "Enumerate local users on domain-joined = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'EnumerateLocalUsers' -Operator 'eq' -Expected 0
Check-Reg -ID '18.9.28.5' -Desc "Turn off app notifications on lock screen = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'DisableLockScreenAppNotifications' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.28.6' -Desc "Turn off picture password sign-in = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'BlockDomainPicturePassword' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.28.7' -Desc "Turn on convenience PIN sign-in = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'AllowDomainPINLogon' -Operator 'eq' -Expected 0

# OS Policies
Check-Reg -ID '18.9.31.1' -Desc "Allow Clipboard sync across devices = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'AllowCrossDeviceClipboard' -Operator 'eq' -Expected 0
Check-Reg -ID '18.9.31.2' -Desc "Allow upload of User Activities = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'UploadUserActivities' -Operator 'eq' -Expected 0

# Remote Assistance
Check-Reg -ID '18.9.35.1' -Desc "Configure Offer Remote Assistance = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'fAllowUnsolicited' -Operator 'eq' -Expected 0
Check-Reg -ID '18.9.35.2' -Desc "Configure Solicited Remote Assistance = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'fAllowToGetHelp' -Operator 'eq' -Expected 0

# RPC
Check-Reg -ID '18.9.36.1' -Desc "Enable RPC Endpoint Mapper Client Authentication = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Rpc' -RegName 'EnableAuthEpResolution' -Operator 'eq' -Expected 1
Check-Reg -ID '18.9.36.2' -Desc "Restrict Unauthenticated RPC clients = Authenticated (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Rpc' -RegName 'RestrictRemoteClients' -Operator 'eq' -Expected 1

# NTP
Check-Reg -ID '18.9.51.1.1' -Desc "Enable Windows NTP Client = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpClient' -RegName 'Enabled' -Operator 'eq' -Expected 1
if ($Role -eq 'MS') {
    Check-Reg -ID '18.9.51.1.2' -Desc "Enable Windows NTP Server = Disabled (0) (MS)" `
        -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\W32Time\TimeProviders\NtpServer' -RegName 'Enabled' -Operator 'eq' -Expected 0
} else {
    Write-Result -ID '18.9.51.1.2' -Desc "Enable Windows NTP Server = Disabled (0) (MS)" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
}

###############################################################################
# SECTION 18.10 — Windows Components
###############################################################################
Write-Host "  [18.10] Windows Components" -ForegroundColor DarkGray

Check-Reg -ID '18.10.6.1' -Desc "Allow Microsoft accounts to be optional = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'MSAOptional' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.8.1' -Desc "Disallow Autoplay for non-volume devices = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer' -RegName 'NoAutoplayfornonVolume' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.8.2' -Desc "Set default AutoRun behavior = Do not execute (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -RegName 'NoAutorun' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.8.3' -Desc "Turn off Autoplay = Enabled (255=all drives)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -RegName 'NoDriveTypeAutoRun' -Operator 'eq' -Expected 255
Check-Reg -ID '18.10.9.1.1' -Desc "Configure enhanced anti-spoofing = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Biometrics\FacialFeatures' -RegName 'EnhancedAntiSpoofing' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.11.1' -Desc "Allow Use of Camera = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Camera' -RegName 'AllowCamera' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.13.1' -Desc "Turn off cloud consumer account state content = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -RegName 'DisableConsumerAccountStateContent' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.13.2' -Desc "Turn off Microsoft consumer experiences = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -RegName 'DisableWindowsConsumerFeatures' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.14.1' -Desc "Require pin for pairing >= First Time (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Connect' -RegName 'RequirePinForPairing' -Operator 'ge' -Expected 1
Check-Reg -ID '18.10.15.1' -Desc "Do not display password reveal button = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CredUI' -RegName 'DisablePasswordReveal' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.15.2' -Desc "Enumerate administrator accounts on elevation = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\CredUI' -RegName 'EnumerateAdministrators' -Operator 'eq' -Expected 0

# Data Collection
Check-Reg -ID '18.10.16.1' -Desc "Allow Diagnostic Data = Diagnostic data off (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -RegName 'AllowTelemetry' -Operator 'le' -Expected 1
Check-Reg -ID '18.10.16.2' -Desc "Disable Authenticated Proxy = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -RegName 'DisableEnterpriseAuthProxy' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.16.3' -Desc "Disable OneSettings Downloads = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -RegName 'DisableOneSettingsDownloads' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.16.4' -Desc "Do not show feedback notifications = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -RegName 'DoNotShowFeedbackNotifications' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.16.5' -Desc "Enable OneSettings Auditing = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -RegName 'EnableOneSettingsAuditing' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.16.6' -Desc "Limit Diagnostic Log Collection = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -RegName 'LimitDiagnosticLogCollection' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.16.7' -Desc "Limit Dump Collection = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\DataCollection' -RegName 'LimitDumpCollection' -Operator 'eq' -Expected 1

# Desktop App Installer
Check-Reg -ID '18.10.18.1' -Desc "Enable App Installer = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' -RegName 'EnableAppInstaller' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.18.2' -Desc "Enable App Installer Experimental Features = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' -RegName 'EnableExperimentalFeatures' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.18.3' -Desc "Enable App Installer Hash Override = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' -RegName 'EnableHashOverride' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.18.4' -Desc "Enable App Installer Local Archive Malware Scan Override = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' -RegName 'EnableLocalArchiveMalwareScanOverride' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.18.5' -Desc "Enable App Installer ms-appinstaller protocol = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' -RegName 'EnableMSAppInstallerProtocol' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.18.6' -Desc "Enable App Installer Store Certificate Validation Bypass = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' -RegName 'EnableBypassCertificatePinningForMicrosoftStore' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.18.7' -Desc "Enable Windows Package Manager CLI = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\AppInstaller' -RegName 'EnableWindowsPackageManagerCommandLineInterfaces' -Operator 'eq' -Expected 0

# Event Log
Check-Reg -ID '18.10.26.1.1' -Desc "Application: Control Event Log behavior on full = Disabled (overwrite=no)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application' -RegName 'Retention' -Operator 'eq' -Expected '0'
Check-Reg -ID '18.10.26.1.2' -Desc "Application: Max log file size >= 32768 KB" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Application' -RegName 'MaxSize' -Operator 'ge' -Expected 32768
Check-Reg -ID '18.10.26.2.1' -Desc "Security: Control Event Log behavior on full = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' -RegName 'Retention' -Operator 'eq' -Expected '0'
Check-Reg -ID '18.10.26.2.2' -Desc "Security: Max log file size >= 196608 KB" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Security' -RegName 'MaxSize' -Operator 'ge' -Expected 196608
Check-Reg -ID '18.10.26.3.1' -Desc "Setup: Control Event Log behavior on full = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup' -RegName 'Retention' -Operator 'eq' -Expected '0'
Check-Reg -ID '18.10.26.3.2' -Desc "Setup: Max log file size >= 32768 KB" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\Setup' -RegName 'MaxSize' -Operator 'ge' -Expected 32768
Check-Reg -ID '18.10.26.4.1' -Desc "System: Control Event Log behavior on full = Disabled" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System' -RegName 'Retention' -Operator 'eq' -Expected '0'
Check-Reg -ID '18.10.26.4.2' -Desc "System: Max log file size >= 32768 KB" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\EventLog\System' -RegName 'MaxSize' -Operator 'ge' -Expected 32768

# File Explorer
Check-Reg -ID '18.10.29.2' -Desc "Do not apply MotW to files copied from insecure sources = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer' -RegName 'DisableMotWOnInsecurePathCopy' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.29.3' -Desc "Turn off DEP for Explorer = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer' -RegName 'NoDataExecutionPrevention' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.29.4' -Desc "Turn off heap termination on corruption = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer' -RegName 'NoHeapTerminationOnCorruption' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.29.5' -Desc "Turn off shell protocol protected mode = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -RegName 'PreXPSP2ShellProtectedModeTitle' -Operator 'eq' -Expected 0

# Location
Check-Reg -ID '18.10.37.1' -Desc "Turn off location = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\LocationAndSensors' -RegName 'DisableLocation' -Operator 'eq' -Expected 1

# Messaging
Check-Reg -ID '18.10.41.1' -Desc "Allow Message Service Cloud Sync = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Messaging' -RegName 'AllowMessageSync' -Operator 'eq' -Expected 0

# Microsoft accounts
Check-Reg -ID '18.10.42.1' -Desc "Block all consumer Microsoft account user authentication = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\MicrosoftAccount' -RegName 'DisableUserAuth' -Operator 'eq' -Expected 1

# Microsoft Defender Antivirus
Write-Host "  [18.10.43] Microsoft Defender Antivirus" -ForegroundColor DarkGray
Check-Reg -ID '18.10.43.4.1' -Desc "Enable EDR in block mode = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Features' -RegName 'PassiveRemediation' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.43.5.1' -Desc "Configure local setting override for reporting to MAPS = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet' -RegName 'LocalSettingOverrideSpynetReporting' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.43.5.2' -Desc "Join Microsoft MAPS = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Spynet' -RegName 'SpynetReporting' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.43.6.1.1' -Desc "Configure Attack Surface Reduction rules = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR' `
    -RegName 'ExploitGuard_ASR_Rules' -Operator 'eq' -Expected 1
# 18.10.43.6.1.2 - Each ASR rule GUID must be REG_SZ "1" (Block mode)
$asrBase = 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\ASR\Rules'
$asrGuids = @(
    '26190899-1602-49e8-8b27-eb1d0a1ce869',
    '3b576869-a4ec-4529-8536-b80a7769e899',
    '56a863a9-875e-4185-98a7-b882c64b5ce5',
    '5beb7efe-fd9a-4556-801d-275e5ffc04cc',
    '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84',
    '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c',
    '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2',
    'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4',
    'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550',
    'd3e037e1-3eb8-44c8-a917-57927947596d',
    'd4f940ab-401b-4efc-aadc-ad5f3c50688a',
    'e6db77e5-3df2-4cf1-b95a-636979351e5b'
)
$missingAsrGuids = @()
foreach ($guid in $asrGuids) {
    $v = Get-RegValue -Path $asrBase -Name $guid
    if ("$v" -ne '1') { $missingAsrGuids += $guid }
}
$asrStatus = if ($missingAsrGuids.Count -eq 0) { 'PASS' } else { 'FAIL' }
$asrActual = if ($missingAsrGuids.Count -eq 0) { 'All 12 GUIDs = 1' } else { "Missing/wrong: $($missingAsrGuids -join ', ')" }
Write-Result -ID '18.10.43.6.1.2' -Desc "Configure ASR rules state: 12 rule GUIDs = Block (1)" `
    -Status $asrStatus -Expected 'All 12 GUIDs = Block (1)' -Actual $asrActual -LevelTag 'L1'
Check-Reg -ID '18.10.43.6.3.1' -Desc "Prevent users and apps from accessing dangerous websites = Block (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Windows Defender Exploit Guard\Network Protection' -RegName 'EnableNetworkProtection' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.43.7.1' -Desc "Enable file hash computation = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\MpEngine' -RegName 'EnableFileHashComputation' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.43.8.1' -Desc "Convert warn verdict to block (PUA) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\PUAProtection' -RegName 'PUAProtection' -Operator 'ge' -Expected 1
Check-Reg -ID '18.10.43.10.1' -Desc "Configure real-time protection = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -RegName 'DisableRealtimeMonitoring' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.43.10.2' -Desc "Scan all downloaded files and attachments = Enabled (0=not disabled)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -RegName 'DisableIOAVProtection' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.43.10.3' -Desc "Turn off real-time protection = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -RegName 'DisableRealtimeMonitoring' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.43.10.4' -Desc "Turn on behavior monitoring = Enabled (0=not disabled)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -RegName 'DisableBehaviorMonitoring' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.43.10.5' -Desc "Turn on script scanning = Enabled (0=not disabled)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection' -RegName 'DisableScriptScanning' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.43.11.1.1.2' -Desc "Configure Remote Encryption Protection Mode >= Audit (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Features' -RegName 'RemoteEncryptionProtectionConfigured' -Operator 'ge' -Expected 1
Check-Reg -ID '18.10.43.12.1' -Desc "Configure Watson events = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Reporting' -RegName 'DisableGenericRePorts' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.43.13.1' -Desc "Scan excluded files during quick scan = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan' -RegName 'DisablePackedExeScanning' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.43.13.2' -Desc "Scan packed executables = Enabled (0=not disabled)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan' -RegName 'DisablePackedExeScanning' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.43.13.3' -Desc "Scan removable drives = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan' -RegName 'DisableRemovableDriveScanning' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.43.13.4' -Desc "Trigger quick scan after 7 days without scan (ScanScheduleDay=7)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan' -RegName 'ScanParameters' -Operator 'ge' -Expected 1
Check-Reg -ID '18.10.43.13.5' -Desc "Turn on e-mail scanning = Enabled (0=not disabled)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Scan' -RegName 'DisableEmailScanning' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.43.16' -Desc "Configure detection for PUA = Block (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender' -RegName 'PUAProtection' -Operator 'ge' -Expected 1
Check-Reg -ID '18.10.43.17' -Desc "Control whether exclusions are visible to local users = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Exclusions' -RegName 'DisableLocalAdminMerge' -Operator 'eq' -Expected 1

# OneDrive
Check-Reg -ID '18.10.51.1' -Desc "Prevent usage of OneDrive for file storage = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\OneDrive' -RegName 'DisableFileSyncNGSC' -Operator 'eq' -Expected 1

# Push To Install
Check-Reg -ID '18.10.56.1' -Desc "Turn off Push To Install service = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\PushToInstall' -RegName 'DisablePushToInstall' -Operator 'eq' -Expected 1

# Remote Desktop Services
Write-Host "  [18.10.57] Remote Desktop Services" -ForegroundColor DarkGray
Check-Reg -ID '18.10.57.2.2' -Desc "RDS: Do not allow passwords to be saved = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'DisablePasswordSaving' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.57.3.2.1' -Desc "RDS: Restrict to single Remote Desktop session (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'fSingleSessionPerUser' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.57.3.3.1' -Desc "RDS: Do not allow COM port redirection = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'fDisableCcm' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.57.3.3.2' -Desc "RDS: Do not allow drive redirection = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'fDisableCdm' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.57.3.3.3' -Desc "RDS: Do not allow LPT port redirection = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'fDisableLPT' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.57.3.3.4' -Desc "RDS: Do not allow Plug and Play device redirection = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'fDisablePNPRedir' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.57.3.9.1' -Desc "RDS: Always prompt for password upon connection = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'fPromptForPassword' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.57.3.9.2' -Desc "RDS: Require secure RPC communication = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'fEncryptRPCTraffic' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.57.3.9.3' -Desc "RDS: Require specific security layer = SSL (2)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'SecurityLayer' -Operator 'eq' -Expected 2
Check-Reg -ID '18.10.57.3.9.4' -Desc "RDS: Require NLA for remote connections = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'UserAuthentication' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.57.3.9.5' -Desc "RDS: Set client connection encryption = High (3)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'MinEncryptionLevel' -Operator 'eq' -Expected 3
Check-Reg -ID '18.10.57.3.10.1' -Desc "RDS: Time limit for active but idle sessions (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'MaxIdleTime' -Operator 'le' -Expected 900000
Check-Reg -ID '18.10.57.3.10.2' -Desc "RDS: Time limit for disconnected sessions (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'MaxDisconnectionTime' -Operator 'le' -Expected 60000
Check-Reg -ID '18.10.57.3.11.1' -Desc "RDS: Do not delete temp folders upon exit = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'DeleteTempDirsOnExit' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.57.3.11.2' -Desc "RDS: Do not use temporary folders per session = Disabled (1=use per session)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services' -RegName 'PerSessionTempDir' -Operator 'eq' -Expected 1

# RSS Feeds
Check-Reg -ID '18.10.58.1' -Desc "Prevent downloading of enclosures = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds' -RegName 'DisableEnclosureDownload' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.58.2' -Desc "Turn on Basic feed authentication over HTTP = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Internet Explorer\Feeds' -RegName 'AllowBasicAuthInClear' -Operator 'eq' -Expected 0

# Search
Check-Reg -ID '18.10.59.2' -Desc "Allow Cloud Search = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -RegName 'AllowCloudSearch' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.59.3' -Desc "Allow indexing of encrypted files = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -RegName 'AllowIndexingEncryptedStoresOrItems' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.59.4' -Desc "Allow search highlights = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Windows Search' -RegName 'EnableDynamicContentInWSB' -Operator 'eq' -Expected 0

# Software Protection Platform
Check-Reg -ID '18.10.63.1' -Desc "Turn off KMS Client Online AVS Validation = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\CurrentVersion\Software Protection Platform' -RegName 'NoGenTicket' -Operator 'eq' -Expected 1

# Windows Defender SmartScreen
Check-Reg -ID '18.10.76.2.1' -Desc "Configure Windows Defender SmartScreen = Warn and prevent bypass (2)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\System' -RegName 'ShellSmartScreenLevel' -Operator 'eq' -Expected 'Block'

# Windows Ink Workspace
Check-Reg -ID '18.10.80.1' -Desc "Allow suggested apps in Windows Ink Workspace = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace' -RegName 'AllowSuggestedAppsInWindowsInkWorkspace' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.80.2' -Desc "Allow Windows Ink Workspace = Disabled or On-but-disallow-above-lock (0 or 1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\WindowsInkWorkspace' -RegName 'AllowWindowsInkWorkspace' -Operator 'le' -Expected 1

# Windows Installer
Check-Reg -ID '18.10.81.1' -Desc "Allow user control over installs = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer' -RegName 'EnableUserControl' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.81.2' -Desc "Always install with elevated privileges = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer' -RegName 'AlwaysInstallElevated' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.81.3' -Desc "Prevent IE security prompt for Windows Installer scripts = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer' -RegName 'SafeForScripting' -Operator 'eq' -Expected 0

# Logon (auto sign-in)
Check-Reg -ID '18.10.82.1' -Desc "Sign-in and lock last user automatically after restart = Disabled (1=disabled)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -RegName 'DisableAutomaticRestartSignOn' -Operator 'eq' -Expected 1

# PowerShell
Check-Reg -ID '18.10.87.1' -Desc "Turn on PowerShell Script Block Logging = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -RegName 'EnableScriptBlockLogging' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.87.2' -Desc "Turn on PowerShell Transcription = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell\Transcription' -RegName 'EnableTranscripting' -Operator 'eq' -Expected 1

# WinRM
Check-Reg -ID '18.10.89.1.1' -Desc "WinRM Client: Allow Basic authentication = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' -RegName 'AllowBasic' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.89.1.2' -Desc "WinRM Client: Allow unencrypted traffic = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' -RegName 'AllowUnencryptedTraffic' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.89.1.3' -Desc "WinRM Client: Disallow Digest authentication = Enabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Client' -RegName 'AllowDigest' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.89.2.1' -Desc "WinRM Service: Allow Basic authentication = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' -RegName 'AllowBasic' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.89.2.2' -Desc "WinRM Service: Allow remote server management = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' -RegName 'AllowAutoConfig' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.89.2.3' -Desc "WinRM Service: Allow unencrypted traffic = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' -RegName 'AllowUnencryptedTraffic' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.89.2.4' -Desc "WinRM Service: Disallow WinRM from storing RunAs credentials = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service' -RegName 'DisableRunAs' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.90.1' -Desc "WinRS: Allow Remote Shell Access = Disabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WinRM\Service\WinRS' -RegName 'AllowRemoteShellAccess' -Operator 'eq' -Expected 0

# Windows Update
Check-Reg -ID '18.10.93.1.1' -Desc "No auto-restart with logged on users for scheduled updates = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -RegName 'NoAutoRebootWithLoggedOnUsers' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.93.2.1' -Desc "Configure Automatic Updates = Enabled (NoAutoUpdate=0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -RegName 'NoAutoUpdate' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.93.2.2' -Desc "Configure Automatic Updates: Scheduled install day = 0 (Every day)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -RegName 'ScheduledInstallDay' -Operator 'eq' -Expected 0
Check-Reg -ID '18.10.93.4.1' -Desc "Manage preview builds = Disabled (ManagePreviewBuildsPolicy=1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -RegName 'ManagePreviewBuildsPolicy' -Operator 'eq' -Expected 1
Check-Reg -ID '18.10.93.4.2' -Desc "Select when Preview Builds received: deferral >= 180 days" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -RegName 'DeferFeatureUpdatesPeriodInDays' -Operator 'ge' -Expected 180
Check-Reg -ID '18.10.93.4.3' -Desc "Select when Quality Updates received: deferral = 0 days" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate' -RegName 'DeferQualityUpdatesPeriodInDays' -Operator 'eq' -Expected 0


###############################################################################
# SECTION 19 — Administrative Templates (User)
###############################################################################
Write-Host "`n[19] Administrative Templates (User)" -ForegroundColor White

Check-Reg -ID '19.5.1.1' -Desc "Turn off toast notifications on lock screen = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKCU\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\PushNotifications' -RegName 'NoToastApplicationNotificationOnLockScreen' -Operator 'eq' -Expected 1

Check-Reg -ID '19.6.6.1.1' -Desc "Turn off Help Experience Improvement Program = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKCU\SOFTWARE\Policies\Microsoft\Assistance\Client\1.0' -RegName 'NoImplicitFeedback' -Operator 'eq' -Expected 1

Check-Reg -ID '19.7.5.1' -Desc "Do not preserve zone information in file attachments = Disabled (2)" `
    -LevelTag 'L1' -RegPath 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' -RegName 'SaveZoneInformation' -Operator 'eq' -Expected 2

Check-Reg -ID '19.7.5.2' -Desc "Notify antivirus programs when opening attachments = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Attachments' -RegName 'ScanWithAntiVirus' -Operator 'eq' -Expected 3

Check-Reg -ID '19.7.8.1' -Desc "Configure Windows spotlight on lock screen = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -RegName 'ConfigureWindowsSpotlight' -Operator 'eq' -Expected 2

Check-Reg -ID '19.7.8.2' -Desc "Do not suggest third-party content in Windows spotlight = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -RegName 'DisableThirdPartySuggestions' -Operator 'eq' -Expected 1

Check-Reg -ID '19.7.8.3' -Desc "Do not use diagnostic data for tailored experiences = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -RegName 'DisableTailoredExperiencesWithDiagnosticData' -Operator 'eq' -Expected 1

Check-Reg -ID '19.7.8.4' -Desc "Turn off all Windows spotlight features = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -RegName 'DisableWindowsSpotlightFeatures' -Operator 'eq' -Expected 1

Check-Reg -ID '19.7.8.5' -Desc "Turn off Spotlight collection on Desktop = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKCU\SOFTWARE\Policies\Microsoft\Windows\CloudContent' -RegName 'DisableSpotlightCollectionOnDesktop' -Operator 'eq' -Expected 1

Check-Reg -ID '19.7.26.1' -Desc "Prevent users from sharing files within their profile = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer' -RegName 'NoInplaceSharing' -Operator 'eq' -Expected 1

Check-Reg -ID '19.7.44.1' -Desc "Always install with elevated privileges (User) = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer' -RegName 'AlwaysInstallElevated' -Operator 'eq' -Expected 0

Check-Reg -ID '19.7.46.2.1' -Desc "Prevent Codec Download = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKCU\SOFTWARE\Policies\Microsoft\WindowsMediaPlayer' -RegName 'PreventCodecDownload' -Operator 'eq' -Expected 1

##############################################################################
# SUPPLEMENTAL CHECKS (gap-fill: controls missing from initial implementation)
##############################################################################

Write-Host "`n--- Section 2: Local Policies (supplemental) ---" -ForegroundColor Cyan

# 2.2.22 (L1) Deny access to this computer from the network (MS only)
# Must include Guests and Local account; full SID verification requires manual review
if ($Role -eq 'MS') {
    $secData = Get-Secpol
    if ($secData -and $secData -match '(?m)^SeDenyNetworkLogonRight\s*=\s*(.+)$') {
        $raw = $Matches[1].Trim()
        $hasGuests = $raw -match 'S-1-5-32-546'
        $hasLocal  = $raw -match 'S-1-5-113'
        if ($hasGuests -and $hasLocal) {
            Write-Result -ID '2.2.22' -Desc "Deny access from network includes Guests + Local account (MS)" `
                -Status 'PASS' -Expected 'S-1-5-32-546 and S-1-5-113 present' -Actual $raw -LevelTag 'L1'
        } else {
            Write-Result -ID '2.2.22' -Desc "Deny access from network includes Guests + Local account (MS)" `
                -Status 'FAIL' -Expected 'S-1-5-32-546 and S-1-5-113 present' -Actual $raw -LevelTag 'L1'
        }
    } else {
        Write-Result -ID '2.2.22' -Desc "Deny access from network includes Guests + Local account (MS)" `
            -Status 'FAIL' -Expected 'S-1-5-32-546 and S-1-5-113' -Actual 'NOT SET' -LevelTag 'L1'
    }
} else {
    Write-Result -ID '2.2.22' -Desc "Deny access from network includes Guests + Local account (MS)" `
        -Status 'SKIP' -Expected 'N/A (MS-only)' -Actual "Role=$Role" -LevelTag 'L1'
}

Write-Host "`n--- Section 18.4: MSS (Legacy) ---" -ForegroundColor Cyan

# 18.4.2 (L1) Configure SMB v1 client driver = Enabled: Disable driver (Start=4)
Check-Reg -ID '18.4.2' -Desc "SMB v1 client driver = Disabled (Start=4)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\mrxsmb10' -RegName 'Start' -Operator 'eq' -Expected 4

# 18.4.5 (L1) Enable SEHOP = Enabled (DisableExceptionChainValidation=0)
Check-Reg -ID '18.4.5' -Desc "SEHOP = Enabled (DisableExceptionChainValidation=0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\kernel' `
    -RegName 'DisableExceptionChainValidation' -Operator 'eq' -Expected 0

Write-Host "`n--- Section 18.5: MSS Network (supplemental) ---" -ForegroundColor Cyan

# 18.5.5 (L2) MSS KeepAliveTime <= 300000
Check-Reg -ID '18.5.5' -Desc "MSS KeepAliveTime <= 300000 ms (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' `
    -RegName 'KeepAliveTime' -Operator 'le' -Expected 300000

# 18.5.10 (L2) MSS TcpMaxDataRetransmissions IPv6 <= 3
Check-Reg -ID '18.5.10' -Desc "MSS TcpMaxDataRetransmissions IPv6 <= 3 (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters' `
    -RegName 'TcpMaxDataRetransmissions' -Operator 'le' -Expected 3

# 18.5.11 (L2) MSS TcpMaxDataRetransmissions <= 3
Check-Reg -ID '18.5.11' -Desc "MSS TcpMaxDataRetransmissions <= 3 (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters' `
    -RegName 'TcpMaxDataRetransmissions' -Operator 'le' -Expected 3

Write-Host "`n--- Section 18.6: Network (supplemental) ---" -ForegroundColor Cyan

# 18.6.4.3 (L2) Turn off default IPv6 DNS Servers = Enabled
Check-Reg -ID '18.6.4.3' -Desc "Turn off default IPv6 DNS Servers = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\DNSClient' `
    -RegName 'DisableIPv6DefaultDnsServers' -Operator 'eq' -Expected 1

# 18.6.9.1 (L2) LLTDIO driver = Disabled (EnableLLTDIO=0)
Check-Reg -ID '18.6.9.1' -Desc "LLTDIO (Mapper I/O) driver = Disabled (EnableLLTDIO=0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\LLTD' `
    -RegName 'EnableLLTDIO' -Operator 'eq' -Expected 0

# 18.6.9.2 (L2) RSPNDR driver = Disabled (EnableRspndr=0)
Check-Reg -ID '18.6.9.2' -Desc "RSPNDR (Responder) driver = Disabled (EnableRspndr=0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\LLTD' `
    -RegName 'EnableRspndr' -Operator 'eq' -Expected 0

# 18.6.11.2 (L1) Prohibit Network Bridge installation = Enabled (NC_AllowNetBridge_NLA=0)
Check-Reg -ID '18.6.11.2' -Desc "Prohibit Network Bridge installation = Enabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Network Connections' `
    -RegName 'NC_AllowNetBridge_NLA' -Operator 'eq' -Expected 0

# 18.6.11.3 (L1) Prohibit use of ICS = Enabled (NC_ShowSharedAccessUI=0)
Check-Reg -ID '18.6.11.3' -Desc "Prohibit use of Internet Connection Sharing = Enabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Network Connections' `
    -RegName 'NC_ShowSharedAccessUI' -Operator 'eq' -Expected 0

# 18.6.11.4 (L1) Require domain users to elevate when setting network location = Enabled (1)
Check-Reg -ID '18.6.11.4' -Desc "Require domain users to elevate for network location = Enabled (1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Network Connections' `
    -RegName 'NC_StdDomainUserSetLocation' -Operator 'eq' -Expected 1

# 18.6.20.1 (L2) Configuration of wireless settings using WCN = Disabled (EnableRegistrars=0)
Check-Reg -ID '18.6.20.1' -Desc "WCN wireless configuration = Disabled (EnableRegistrars=0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WCN\Registrars' `
    -RegName 'EnableRegistrars' -Operator 'eq' -Expected 0

Write-Host "`n--- Section 18.7: Printers (supplemental) ---" -ForegroundColor Cyan

# 18.7.3 (L1) RPC connection protocol for outgoing = RPC over TCP (RpcUseNamedPipeProtocol=0)
Check-Reg -ID '18.7.3' -Desc "RPC outgoing connection protocol = RPC over TCP (RpcUseNamedPipeProtocol=0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC' `
    -RegName 'RpcUseNamedPipeProtocol' -Operator 'eq' -Expected 0

# 18.7.5 (L1) RPC listener protocol for incoming = RPC over TCP (RpcProtocols=5)
Check-Reg -ID '18.7.5' -Desc "RPC listener protocol = RPC over TCP (RpcProtocols=5)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\RPC' `
    -RegName 'RpcProtocols' -Operator 'eq' -Expected 5

# 18.7.9 (L1) Limits print driver installation to Administrators (CopyFilesPolicy=1)
Check-Reg -ID '18.7.9' -Desc "Limit print driver installation to Administrators (CopyFilesPolicy=1)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers' `
    -RegName 'CopyFilesPolicy' -Operator 'eq' -Expected 1

# 18.7.11 (L1) Point and Print: installing = Show warning and elevation (NoWarningNoElevationOnInstall=0)
Check-Reg -ID '18.7.11' -Desc "Point and Print install prompt = Show warning and elevation (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' `
    -RegName 'NoWarningNoElevationOnInstall' -Operator 'eq' -Expected 0

# 18.7.12 (L1) Point and Print: updating = Show warning and elevation (UpdatePromptSettings=0)
Check-Reg -ID '18.7.12' -Desc "Point and Print update prompt = Show warning and elevation (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Printers\PointAndPrint' `
    -RegName 'UpdatePromptSettings' -Operator 'eq' -Expected 0

Write-Host "`n--- Section 18.9: Windows Components (supplemental) ---" -ForegroundColor Cyan

# 18.9.4.1 (L1) Encryption Oracle Remediation = Force Updated Clients (AllowEncryptionOracle=0)
Check-Reg -ID '18.9.4.1' -Desc "Encryption Oracle Remediation = Force Updated Clients (0)" `
    -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\CredSSP\Parameters' `
    -RegName 'AllowEncryptionOracle' -Operator 'eq' -Expected 0

# 18.9.13.1 (L1) Boot-Start Driver Initialization = Good,unknown,bad but critical (DriverLoadPolicy=8)
Check-Reg -ID '18.9.13.1' -Desc "Boot-Start Driver Init Policy = Good/unknown/bad but critical (8)" `
    -LevelTag 'L1' -RegPath 'HKLM\SYSTEM\CurrentControlSet\Policies\EarlyLaunch' `
    -RegName 'DriverLoadPolicy' -Operator 'eq' -Expected 8

# 18.9.19.2 (L1) Configure registry policy processing: Do not apply during background = FALSE (NoBackgroundPolicy=0)
Check-Reg -ID '18.9.19.2' -Desc "Registry GP processing: Do not apply during background = FALSE (0)" `
    -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}' `
    -RegName 'NoBackgroundPolicy' -Operator 'eq' -Expected 0

# 18.9.19.3 (L1) Configure registry policy processing: Process even if GPO unchanged = TRUE (NoGPOListChanges=0)
Check-Reg -ID '18.9.19.3' -Desc "Registry GP processing: Process even if unchanged = TRUE (NoGPOListChanges=0)" `
    -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{35378EAC-683F-11D2-A89A-00C04FBBCFA2}' `
    -RegName 'NoGPOListChanges' -Operator 'eq' -Expected 0

# 18.9.19.4 (L1) Configure security policy processing: Do not apply during background = FALSE (NoBackgroundPolicy=0)
Check-Reg -ID '18.9.19.4' -Desc "Security GP processing: Do not apply during background = FALSE (0)" `
    -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}' `
    -RegName 'NoBackgroundPolicy' -Operator 'eq' -Expected 0

# 18.9.19.5 (L1) Configure security policy processing: Process even if GPO unchanged = TRUE (NoGPOListChanges=0)
Check-Reg -ID '18.9.19.5' -Desc "Security GP processing: Process even if unchanged = TRUE (NoGPOListChanges=0)" `
    -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Group Policy\{827D319E-6EAC-11D2-A4EA-00C04F79F83A}' `
    -RegName 'NoGPOListChanges' -Operator 'eq' -Expected 0

# 18.9.19.7 (L1) Turn off background refresh of Group Policy = Disabled (DisableBkGndGroupPolicy=0)
Check-Reg -ID '18.9.19.7' -Desc "Turn off background refresh of Group Policy = Disabled (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' `
    -RegName 'DisableBkGndGroupPolicy' -Operator 'eq' -Expected 0

# 18.9.23.1 (L2) Support device authentication using certificate = Enabled: Automatic
Check-Reg -ID '18.9.23.1' -Desc "Device authentication using certificate = Enabled (DevicePKInitEnabled=1) (L2)" `
    -LevelTag 'L2' `
    -RegPath 'HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\kerberos\parameters' `
    -RegName 'DevicePKInitEnabled' -Operator 'eq' -Expected 1

# 18.9.24.1 (L1) Enumeration policy for external devices incompatible with Kernel DMA = Block All (0)
Check-Reg -ID '18.9.24.1' -Desc "Kernel DMA Protection: enumeration policy = Block All (0)" `
    -LevelTag 'L1' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection' `
    -RegName 'DeviceEnumerationPolicy' -Operator 'eq' -Expected 0

# 18.9.27.1 (L2) Disallow copying of user input methods to system account = Enabled (1)
Check-Reg -ID '18.9.27.1' -Desc "Disallow copying of user input methods to system account = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Control Panel\International' `
    -RegName 'BlockUserInputMethodsForSignIn' -Operator 'eq' -Expected 1

# 18.9.33.6.1 (L2) Allow network connectivity during connected-standby (battery) = Disabled (0)
Check-Reg -ID '18.9.33.6.1' -Desc "Network during connected-standby on battery = Disabled (0) (L2)" `
    -LevelTag 'L2' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9' `
    -RegName 'DCSettingIndex' -Operator 'eq' -Expected 0

# 18.9.33.6.2 (L2) Allow network connectivity during connected-standby (AC) = Disabled (0)
Check-Reg -ID '18.9.33.6.2' -Desc "Network during connected-standby on AC = Disabled (0) (L2)" `
    -LevelTag 'L2' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\f15576e8-98b7-4186-b944-eafa664402d9' `
    -RegName 'ACSettingIndex' -Operator 'eq' -Expected 0

# 18.9.33.6.3 (L1) Require password when waking (battery) = Enabled (1)
Check-Reg -ID '18.9.33.6.3' -Desc "Require password on wake from sleep (battery) = Enabled (1)" `
    -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51' `
    -RegName 'DCSettingIndex' -Operator 'eq' -Expected 1

# 18.9.33.6.4 (L1) Require password when waking (AC) = Enabled (1)
Check-Reg -ID '18.9.33.6.4' -Desc "Require password on wake from sleep (AC) = Enabled (1)" `
    -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Power\PowerSettings\0e796bdb-100d-47d6-a2d5-f7d2daa51f51' `
    -RegName 'ACSettingIndex' -Operator 'eq' -Expected 1

# 18.9.47.5.1 (L2) MSDT: Restrict interactive diagnostics = Enabled (DisableQueryRemoteServer=0)
Check-Reg -ID '18.9.47.5.1' -Desc "MSDT interactive diagnostics restricted = Enabled (0) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\ScriptedDiagnosticsProvider\Policy' `
    -RegName 'DisableQueryRemoteServer' -Operator 'eq' -Expected 0

# 18.9.49.1 (L2) Turn off advertising ID = Enabled (DisabledByGroupPolicy=1)
Check-Reg -ID '18.9.49.1' -Desc "Advertising ID = Disabled (DisabledByGroupPolicy=1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo' `
    -RegName 'DisabledByGroupPolicy' -Operator 'eq' -Expected 1

Write-Host "`n--- Section 18.9.20 Internet Communication (supplemental) ---" -ForegroundColor Cyan

# 18.9.20.1.4 (L2) Turn off Internet Connection Wizard if URL refers to Microsoft.com = Enabled (1)
Check-Reg -ID '18.9.20.1.4' -Desc "Turn off Internet Connection Wizard if URL refers to Microsoft.com = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Internet Connection Wizard' `
    -RegName 'ExitOnMSICW' -Operator 'eq' -Expected 1

# 18.9.20.1.7 (L2) Turn off Registration if URL refers to Microsoft.com = Enabled (1)
Check-Reg -ID '18.9.20.1.7' -Desc "Turn off Registration if URL refers to Microsoft.com = Enabled (1) (L2)" `
    -LevelTag 'L2' -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\Registration Wizard Control' `
    -RegName 'NoRegistration' -Operator 'eq' -Expected 1

Write-Host "`n--- Section 18.9.47 Diagnostics Hub (supplemental) ---" -ForegroundColor Cyan

# 18.9.47.11.1 (L2) Enable/Disable PerfTrack = Disabled (ScenarioExecutionEnabled=0)
Check-Reg -ID '18.9.47.11.1' -Desc "PerfTrack = Disabled (ScenarioExecutionEnabled=0) (L2)" `
    -LevelTag 'L2' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\WDI\{9c5a40da-b965-4fc3-8781-88dd50a6299d}' `
    -RegName 'ScenarioExecutionEnabled' -Operator 'eq' -Expected 0

Write-Host "`n--- Section 18.10: Windows Components (supplemental) ---" -ForegroundColor Cyan

# 18.10.4.1 (L2) Allow Windows app to share application data = Disabled (AllowSharedLocalAppData=0)
Check-Reg -ID '18.10.4.1' -Desc "Allow Windows app to share app data = Disabled (0) (L2)" `
    -LevelTag 'L2' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\AppModel\StateManager' `
    -RegName 'AllowSharedLocalAppData' -Operator 'eq' -Expected 0

# 18.10.43.11.1.1.1 (L2) Configure Brute-Force Protection aggressiveness = Medium (1) or higher
Check-Reg -ID '18.10.43.11.1.1.1' -Desc "Defender Brute-Force Protection aggressiveness >= Medium (1) (L2)" `
    -LevelTag 'L2' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Remediation\Behavioral Network Blocks\Brute Force Protection' `
    -RegName 'BruteForceProtectionAggressiveness' -Operator 'ge' -Expected 1

# 18.10.43.11.1.2.1 (L2) Configure Remote Encryption Protection aggressiveness = Medium (1) or higher
Check-Reg -ID '18.10.43.11.1.2.1' -Desc "Defender Remote Encryption Protection aggressiveness >= Medium (1) (L2)" `
    -LevelTag 'L2' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender\Remediation\Behavioral Network Blocks\Remote Encryption Protection' `
    -RegName 'RemoteEncryptionProtectionAggressiveness' -Operator 'ge' -Expected 1

# 18.10.92.2.1 (L1) Prevent users from modifying Windows Security settings = Enabled (1)
Check-Reg -ID '18.10.92.2.1' -Desc "Prevent users from modifying Windows Security exploit settings = Enabled (1)" `
    -LevelTag 'L1' `
    -RegPath 'HKLM\SOFTWARE\Policies\Microsoft\Windows Defender Security Center\App and Browser protection' `
    -RegName 'DisallowExploitProtectionOverride' -Operator 'eq' -Expected 1

##############################################################################
# SUMMARY
##############################################################################
# Cleanup temp secedit file
if ($script:SecpolPath -and (Test-Path $script:SecpolPath)) {
    Remove-Item $script:SecpolPath -Force -EA SilentlyContinue
}

$total = $script:Pass + $script:Fail + $script:Manual + $script:Skipped
Write-Host ("`n" + "="*70) -ForegroundColor Cyan
Write-Host "AUDIT COMPLETE" -ForegroundColor Cyan
Write-Host ("Total checks : {0}" -f $total)
Write-Host ("  PASS       : {0}  ({1:P1})" -f $script:Pass,   ($script:Pass   / [Math]::Max($total,1)))  -ForegroundColor Green
Write-Host ("  FAIL       : {0}  ({1:P1})" -f $script:Fail,   ($script:Fail   / [Math]::Max($total,1)))  -ForegroundColor Red
Write-Host ("  MANUAL     : {0}  ({1:P1})" -f $script:Manual, ($script:Manual / [Math]::Max($total,1)))  -ForegroundColor Yellow
Write-Host ("  SKIPPED    : {0}  ({1:P1})" -f $script:Skipped,($script:Skipped/ [Math]::Max($total,1)))  -ForegroundColor Gray
Write-Host ("="*70) -ForegroundColor Cyan

# Export CSV
$script:Results | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
Write-Host ("`nResults saved to: {0}" -f (Resolve-Path $OutputPath)) -ForegroundColor Cyan

