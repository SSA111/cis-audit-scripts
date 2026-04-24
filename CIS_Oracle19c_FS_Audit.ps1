#Requires -Version 5.1
<#
.SYNOPSIS
    CIS Oracle Database 19c Benchmark v2.0.0 — File System Checks (Windows)
.DESCRIPTION
    Evaluates listener.ora (checks 2.1.1-2.1.4) and sqlnet.ora (checks 2.2.1-2.2.11)
    against the CIS Oracle Database 19c Benchmark v2.0.0.
    Run locally on the Windows server where Oracle 19c is installed.
.PARAMETER ListenerOra
    Full path to listener.ora. Auto-detected from ORACLE_HOME / TNS_ADMIN / common paths if omitted.
.PARAMETER SqlnetOra
    Full path to sqlnet.ora. Auto-detected from ORACLE_HOME / TNS_ADMIN / common paths if omitted.
.PARAMETER Report
    Output path for the HTML report (default: .\cis_oracle19c_fs_<timestamp>.html).
.EXAMPLE
    .\cis_oracle19c_fs_audit.ps1
.EXAMPLE
    .\cis_oracle19c_fs_audit.ps1 -Report C:\audit\fs_report.html
.EXAMPLE
    .\cis_oracle19c_fs_audit.ps1 -ListenerOra "D:\oracle\network\admin\listener.ora"
#>
[CmdletBinding()]
param(
    [string]$ListenerOra = '',
    [string]$SqlnetOra   = '',
    [string]$Report      = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Continue'

$Script:Results    = [System.Collections.Generic.List[hashtable]]::new()
$Script:PassCount  = 0
$Script:FailCount  = 0
$Script:WarnCount  = 0
$Script:InfoCount  = 0
$Script:ErrorCount = 0

function Write-Banner {
    $line = '═' * 80
    Write-Host ""
    Write-Host $line                                                                                    -ForegroundColor Cyan
    Write-Host '  CIS Oracle Database 19c Benchmark v2.0.0  —  File System Checks (Windows)'          -ForegroundColor Cyan
    Write-Host $line                                                                                    -ForegroundColor Cyan
    Write-Host ""
}

function Write-Section([string]$Title) {
    Write-Host ""
    Write-Host "  +-- $Title" -ForegroundColor Yellow
}

function Add-Result {
    param(
        [string]$Id,
        [string]$Section,
        [string]$Title,
        [string]$Status,
        [string]$Expected = '',
        [string]$Actual   = '',
        [string]$Fix      = ''
    )
    $color = switch ($Status) {
        'PASS'  { 'Green'  }
        'FAIL'  { 'Red'    }
        'WARN'  { 'Yellow' }
        'INFO'  { 'Cyan'   }
        default { 'Gray'   }
    }
    Write-Host "    [$($Status.PadRight(5))] $($Id.PadRight(8)) $Title" -ForegroundColor $color
    switch ($Status) {
        'PASS'  { $Script:PassCount++  }
        'FAIL'  { $Script:FailCount++  }
        'WARN'  { $Script:WarnCount++  }
        'INFO'  { $Script:InfoCount++  }
        'ERROR' { $Script:ErrorCount++ }
    }
    $Script:Results.Add(@{
        Id       = $Id
        Section  = $Section
        Title    = $Title
        Status   = $Status
        Expected = $Expected
        Actual   = $Actual
        Fix      = $Fix
    }) | Out-Null
}

function ConvertTo-HtmlEncoded([string]$Text) {
    if (-not $Text) { return '' }
    $Text -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;' -replace '"','&quot;'
}

function Find-OracleFile([string]$FileName) {
    $candidates = [System.Collections.Generic.List[string]]::new()

    if ($env:ORACLE_HOME) { $candidates.Add("$env:ORACLE_HOME\network\admin\$FileName") }
    if ($env:TNS_ADMIN)   { $candidates.Add("$env:TNS_ADMIN\$FileName") }

    foreach ($d in 'C','D','E') {
        $candidates.Add("${d}:\app\oracle\product\19.0.0\dbhome_1\network\admin\$FileName")
        $candidates.Add("${d}:\app\oracle\product\19c\dbhome_1\network\admin\$FileName")
        $candidates.Add("${d}:\oracle\product\19.0.0\dbhome_1\network\admin\$FileName")
        $candidates.Add("${d}:\oracle\product\19c\dbhome_1\network\admin\$FileName")
        $candidates.Add("${d}:\Oracle\19c\network\admin\$FileName")
        $candidates.Add("${d}:\Oracle\network\admin\$FileName")
        $candidates.Add("${d}:\app\Administrator\product\19.0.0\dbhome_1\network\admin\$FileName")
    }

    foreach ($p in $candidates) {
        if ($p -and (Test-Path $p -PathType Leaf)) { return $p }
    }
    return $null
}

function Get-ActiveLines([string[]]$Lines) {
    $Lines | Where-Object { $_.Trim() -ne '' -and -not $_.Trim().StartsWith('#') }
}

function Test-ListenerNotTrue([string[]]$Active, [string]$CheckId, [string]$Key) {
    $hit = @($Active | Where-Object { $_ -imatch "$([regex]::Escape($Key))\s*=\s*TRUE" })
    if ($hit.Count -gt 0) {
        Add-Result $CheckId '2.1' "'$Key' Not TRUE in listener.ora" 'FAIL' `
            "$Key absent or FALSE" "NON-COMPLIANT: $($hit[0].Trim())" "Set $Key=FALSE in listener.ora."
    } else {
        Add-Result $CheckId '2.1' "'$Key' Not TRUE in listener.ora" 'PASS' `
            "$Key absent or FALSE" 'Compliant' "Set $Key=FALSE in listener.ora."
    }
}

function Test-SqlnetNotTrue([string[]]$Active, [string]$CheckId, [string]$Key) {
    $hit = @($Active | Where-Object { $_ -imatch "$([regex]::Escape($Key))\s*=\s*TRUE" })
    if ($hit.Count -gt 0) {
        Add-Result $CheckId '2.2' "'$Key' Not Set in sqlnet.ora" 'FAIL' `
            'Not TRUE or absent' "NON-COMPLIANT: $($hit[0].Trim())" "Set $Key=FALSE or remove it from sqlnet.ora."
    } else {
        Add-Result $CheckId '2.2' "'$Key' Not Set in sqlnet.ora" 'PASS' `
            'Not TRUE or absent' 'Compliant' "Set $Key=FALSE or remove it from sqlnet.ora."
    }
}

function Test-SqlnetKeyValue([string[]]$Active, [string]$CheckId, [string]$Title, [string]$Key, [string]$Required, [string]$Fix) {
    $line = $Active | Where-Object { $_ -imatch "^\s*$([regex]::Escape($Key))\s*=" } | Select-Object -First 1
    if (-not $line) {
        Add-Result $CheckId '2.2' $Title 'FAIL' $Required 'Parameter not found in sqlnet.ora' $Fix
        return
    }
    if ($line -match '=\s*(.+)$') { $val = $Matches[1].Trim() } else { $val = '' }
    $pass = $val -ieq $Required
    Add-Result $CheckId '2.2' $Title $(if ($pass) { 'PASS' } else { 'FAIL' }) $Required "$Key = $val" $Fix
}

function Test-SqlnetEncTypes([string[]]$Active, [string]$CheckId, [string]$Key) {
    $line = $Active | Where-Object { $_ -imatch "$([regex]::Escape($Key))" } | Select-Object -First 1
    if (-not $line) {
        Add-Result $CheckId '2.2' "'$Key' = (AES256)" 'FAIL' '(AES256)' 'Parameter not found in sqlnet.ora' "Add $Key=(AES256) to sqlnet.ora."
        return
    }
    $hasAes  = $line -imatch 'AES256'
    $multi   = $line -match ',\s*\w+'
    $pass    = $hasAes -and (-not $multi)
    $actual  = if ($multi) { "Multiple algorithms: $($line.Trim())" } else { $line.Trim() }
    Add-Result $CheckId '2.2' "'$Key' = (AES256)" $(if ($pass) { 'PASS' } else { 'FAIL' }) '(AES256) only' $actual "Set $Key=(AES256) in sqlnet.ora."
}

function Test-Section21([string]$FilePath) {
    Write-Section '2.1 Listener Settings'

    if (-not $FilePath) { $FilePath = Find-OracleFile 'listener.ora' }

    if (-not $FilePath -or -not (Test-Path $FilePath)) {
        $msg = if ($FilePath) { "File not found: $FilePath" } else {
            'listener.ora not located. Set ORACLE_HOME or pass -ListenerOra.'
        }
        foreach ($id in '2.1.1','2.1.2','2.1.3','2.1.4') {
            Add-Result $id '2.1' 'listener.ora check (file not found)' 'WARN' `
                'File found' $msg 'Set ORACLE_HOME to your Oracle installation directory.'
        }
        return
    }

    Write-Host "      File: $FilePath" -ForegroundColor Gray
    $lines  = Get-Content -Path $FilePath
    $active = @(Get-ActiveLines $lines)

    # 2.1.1 — extproc must not appear
    $found = @($active | Where-Object { $_ -imatch 'extproc' })
    if ($found.Count -gt 0) {
        Add-Result '2.1.1' '2.1' "extproc Is Not Enabled in listener.ora" 'FAIL' `
            'No extproc entries' "extproc found: $($found[0].Trim())" `
            'Remove or comment out all extproc entries from listener.ora and restart the listener.'
    } else {
        Add-Result '2.1.1' '2.1' "extproc Is Not Enabled in listener.ora" 'PASS' `
            'No extproc entries' 'extproc absent' `
            'Remove or comment out all extproc entries from listener.ora and restart the listener.'
    }

    # 2.1.2 / 2.1.3 — weak cert flags must not be TRUE
    Test-ListenerNotTrue $active '2.1.2' 'ACCEPT_MD5_CERTS'
    Test-ListenerNotTrue $active '2.1.3' 'ACCEPT_SHA1_CERTS'

    # 2.1.4 — ALLOWED_WEAK_CERT_ALGORITHMS not set, or = (NONE)
    $line = $active | Where-Object { $_ -imatch 'ALLOWED_WEAK_CERT_ALGORITHMS' } | Select-Object -First 1
    $pass = (-not $line) -or ($line -imatch '=\s*\(NONE\)')
    Add-Result '2.1.4' '2.1' "'ALLOWED_WEAK_CERT_ALGORITHMS' Not Set (or = NONE) in listener.ora" `
        $(if ($pass) { 'PASS' } else { 'FAIL' }) `
        'Not set, or = (NONE)' `
        $(if (-not $line) { 'Not set (compliant)' } else { $line.Trim() }) `
        'Set ALLOWED_WEAK_CERT_ALGORITHMS=(NONE) in listener.ora.'
}

# SECTION 2.2 — SQLNET.ORA Settings
function Test-Section22([string]$FilePath) {
    Write-Section '2.2 SQLNET.ORA Settings'

    if (-not $FilePath) { $FilePath = Find-OracleFile 'sqlnet.ora' }

    if (-not $FilePath -or -not (Test-Path $FilePath)) {
        $msg = if ($FilePath) { "File not found: $FilePath" } else {
            'sqlnet.ora not located. Set ORACLE_HOME or pass -SqlnetOra.'
        }
        foreach ($id in '2.2.1','2.2.2','2.2.3','2.2.4','2.2.5','2.2.6','2.2.7','2.2.8','2.2.9','2.2.10','2.2.11') {
            Add-Result $id '2.2' 'sqlnet.ora check (file not found)' 'WARN' `
                'File found' $msg 'Set ORACLE_HOME to your Oracle installation directory.'
        }
        return
    }

    Write-Host "      File: $FilePath" -ForegroundColor Gray
    $lines  = Get-Content -Path $FilePath
    $active = @(Get-ActiveLines $lines)

    # 2.2.1 — ACCEPT_MD5_CERTS must not be TRUE
    Test-SqlnetNotTrue $active '2.2.1' 'ACCEPT_MD5_CERTS'

    # 2.2.2 — ACCEPT_SHA1_CERTS must not be TRUE
    Test-SqlnetNotTrue $active '2.2.2' 'ACCEPT_SHA1_CERTS'

    # 2.2.3 — ALLOWED_WEAK_CERT_ALGORITHMS not set, or = (NONE)
    $line = $active | Where-Object { $_ -imatch 'ALLOWED_WEAK_CERT_ALGORITHMS' } | Select-Object -First 1
    $pass = (-not $line) -or ($line -imatch '=\s*\(NONE\)')
    Add-Result '2.2.3' '2.2' "'ALLOWED_WEAK_CERT_ALGORITHMS' Not Set (or = NONE) in sqlnet.ora" `
        $(if ($pass) { 'PASS' } else { 'FAIL' }) `
        'Not set, or = (NONE)' `
        $(if (-not $line) { 'Not set (compliant)' } else { $line.Trim() }) `
        'Set ALLOWED_WEAK_CERT_ALGORITHMS=(NONE) in sqlnet.ora.'

    # 2.2.4 / 2.2.5 — logon version
    Test-SqlnetKeyValue $active '2.2.4' "'SQLNET.ALLOWED_LOGON_VERSION_CLIENT' = 12a" `
        'SQLNET.ALLOWED_LOGON_VERSION_CLIENT' '12a' 'Set SQLNET.ALLOWED_LOGON_VERSION_CLIENT=12a in sqlnet.ora.'
    Test-SqlnetKeyValue $active '2.2.5' "'SQLNET.ALLOWED_LOGON_VERSION_SERVER' = 12a" `
        'SQLNET.ALLOWED_LOGON_VERSION_SERVER' '12a' 'Set SQLNET.ALLOWED_LOGON_VERSION_SERVER=12a in sqlnet.ora.'

    # 2.2.6 / 2.2.7 — encryption mode
    Test-SqlnetKeyValue $active '2.2.6' "'SQLNET.ENCRYPTION_CLIENT' = REQUIRED" `
        'SQLNET.ENCRYPTION_CLIENT' 'REQUIRED' 'Set SQLNET.ENCRYPTION_CLIENT=REQUIRED in sqlnet.ora.'
    Test-SqlnetKeyValue $active '2.2.7' "'SQLNET.ENCRYPTION_SERVER' = REQUIRED" `
        'SQLNET.ENCRYPTION_SERVER' 'REQUIRED' 'Set SQLNET.ENCRYPTION_SERVER=REQUIRED in sqlnet.ora.'

    # 2.2.8 / 2.2.9 — encryption algorithm must be AES256 only
    Test-SqlnetEncTypes $active '2.2.8' 'SQLNET.ENCRYPTION_TYPES_CLIENT'
    Test-SqlnetEncTypes $active '2.2.9' 'SQLNET.ENCRYPTION_TYPES_SERVER'

    # 2.2.10 / 2.2.11 — crypto checksum
    Test-SqlnetKeyValue $active '2.2.10' "'SQLNET.CRYPTO_CHECKSUM_CLIENT' = REQUIRED" `
        'SQLNET.CRYPTO_CHECKSUM_CLIENT' 'REQUIRED' 'Set SQLNET.CRYPTO_CHECKSUM_CLIENT=REQUIRED in sqlnet.ora.'
    Test-SqlnetKeyValue $active '2.2.11' "'SQLNET.CRYPTO_CHECKSUM_SERVER' = REQUIRED" `
        'SQLNET.CRYPTO_CHECKSUM_SERVER' 'REQUIRED' 'Set SQLNET.CRYPTO_CHECKSUM_SERVER=REQUIRED in sqlnet.ora.'
}

function Export-HtmlReport([string]$ReportPath) {
    $total = $Script:PassCount + $Script:FailCount + $Script:WarnCount
    $score = if ($total -gt 0) { [math]::Round($Script:PassCount / $total * 100, 1) } else { 0 }
    $sc    = if ($score -ge 80) { '#2ecc71' } elseif ($score -ge 50) { '#f39c12' } else { '#e74c3c' }
    $now   = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $dated = Get-Date -Format 'yyyy-MM-dd'
    $hostN = $env:COMPUTERNAME

    $rowsHtml = foreach ($r in $Script:Results) {
        $css  = switch ($r.Status) { 'PASS' {'pass'} 'FAIL' {'fail'} 'WARN' {'warn'} 'INFO' {'info'} default {'error'} }
        $fixH = if ($r.Fix) { "<div class=`"fix`"><b>Fix:</b> $(ConvertTo-HtmlEncoded $r.Fix)</div>" } else { '' }
        $actH = (ConvertTo-HtmlEncoded $r.Actual) -replace "`n","<br>"
        "<tr class=`"row-$css`">" +
        "<td class=`"id-cell`">$(ConvertTo-HtmlEncoded $r.Id)</td>" +
        "<td>$(ConvertTo-HtmlEncoded $r.Section)</td>" +
        "<td>$(ConvertTo-HtmlEncoded $r.Title)</td>" +
        "<td><span class=`"badge $css`">$($r.Status)</span></td>" +
        "<td class=`"mono`">$(ConvertTo-HtmlEncoded $r.Expected)</td>" +
        "<td class=`"mono`">$actH</td>" +
        "<td>$fixH</td></tr>"
    }

    $secGrps = $Script:Results | Group-Object -Property { $_.Section }
    $cards = foreach ($grp in ($secGrps | Sort-Object Name)) {
        $p   = @($grp.Group | Where-Object { $_.Status -eq 'PASS' }).Count
        $f   = @($grp.Group | Where-Object { $_.Status -eq 'FAIL' }).Count
        $w   = @($grp.Group | Where-Object { $_.Status -in 'WARN','ERROR' }).Count
        $t   = $grp.Group.Count
        $pct = if ($t -gt 0) { [math]::Round($p / $t * 100) } else { 0 }
        $bc  = if ($pct -ge 80) { '#2ecc71' } elseif ($pct -ge 50) { '#f39c12' } else { '#e74c3c' }
        $sn  = ConvertTo-HtmlEncoded $grp.Name
        "<div class=`"sec-card`">" +
        "<div class=`"sec-name`">&#167;$sn</div>" +
        "<div class=`"sec-bar-wrap`"><div class=`"sec-bar`" style=`"width:${pct}%;background:$bc`"></div></div>" +
        "<div class=`"sec-stats`"><span class=`"pass`">${p}P</span> " +
        "<span class=`"fail`">${f}F</span> <span class=`"warn`">${w}W</span> / $t</div></div>"
    }

    $totalChecks = $Script:Results.Count
    $rowsJoined  = $rowsHtml  -join ''
    $cardsJoined = $cards -join ''

    $html = @"
<!DOCTYPE html>
<html lang="en">
<head><meta charset="UTF-8">
<title>CIS Oracle 19c -- File System Audit</title>
<style>
:root{--bg:#0d1117;--bg2:#161b22;--bg3:#21262d;--border:#30363d;--txt:#c9d1d9;--txt2:#8b949e;
  --pass:#2ecc71;--fail:#e74c3c;--warn:#f39c12;--info:#3498db;--err:#95a5a6;}
*{box-sizing:border-box;margin:0;padding:0;}
body{background:var(--bg);color:var(--txt);font-family:'Segoe UI',system-ui,sans-serif;font-size:13px;}
header{background:linear-gradient(135deg,#0f3460,#1a1a2e);border-bottom:3px solid #e94560;padding:28px 40px;}
header h1{font-size:22px;font-weight:700;color:#fff;}
header p{color:var(--txt2);margin-top:6px;font-size:12px;}
.kpi{display:flex;gap:12px;padding:20px 40px;background:var(--bg2);flex-wrap:wrap;}
.kpi-card{background:var(--bg3);border:1px solid var(--border);border-radius:10px;padding:16px 22px;text-align:center;min-width:110px;flex:1;}
.kpi-card .val{font-size:32px;font-weight:800;}
.kpi-card .lbl{font-size:11px;color:var(--txt2);text-transform:uppercase;letter-spacing:.8px;}
.kpi-card.score .val{color:$sc;}
.kpi-card.pass .val{color:var(--pass);}.kpi-card.fail .val{color:var(--fail);}.kpi-card.warn .val{color:var(--warn);}
.sec-grid{display:flex;flex-wrap:wrap;gap:10px;padding:16px 40px;background:var(--bg2);border-top:1px solid var(--border);}
.sec-card{background:var(--bg3);border:1px solid var(--border);border-radius:8px;padding:10px 14px;flex:1;min-width:160px;}
.sec-name{font-size:11px;color:var(--txt2);font-weight:600;margin-bottom:5px;}
.sec-bar-wrap{background:#2a2a3a;border-radius:4px;height:6px;margin-bottom:5px;}
.sec-bar{height:6px;border-radius:4px;}
.sec-stats{font-size:11px;color:var(--txt2);}
.sec-stats .pass{color:var(--pass);}.sec-stats .fail{color:var(--fail);}.sec-stats .warn{color:var(--warn);}
.toolbar{display:flex;gap:8px;padding:14px 40px;background:var(--bg2);border-top:1px solid var(--border);align-items:center;flex-wrap:wrap;}
.toolbar input{background:var(--bg3);border:1px solid var(--border);color:var(--txt);padding:6px 10px;border-radius:6px;font-size:12px;width:240px;}
.btn{background:var(--bg3);border:1px solid var(--border);color:var(--txt2);padding:5px 12px;border-radius:6px;cursor:pointer;font-size:12px;}
.btn.active{border-color:#3498db;color:#fff;background:#1c3a5e;}
.btn.fail-btn.active{border-color:var(--fail);background:#3a1c1c;}
.btn.pass-btn.active{border-color:var(--pass);background:#1c3a26;}
.btn.warn-btn.active{border-color:var(--warn);background:#3a2e1c;}
.wrap{padding:0 40px 40px;overflow-x:auto;}
table{width:100%;border-collapse:collapse;margin-top:16px;}
thead th{background:var(--bg3);color:var(--txt2);padding:10px 8px;text-align:left;font-size:11px;text-transform:uppercase;letter-spacing:.6px;border-bottom:2px solid var(--border);position:sticky;top:0;z-index:5;}
tbody tr{border-bottom:1px solid var(--border);}
tbody tr:hover{background:rgba(56,139,253,.08);}
td{padding:9px 8px;vertical-align:top;}
td.id-cell{font-weight:700;color:var(--txt2);white-space:nowrap;width:54px;}
td.mono{font-family:monospace;font-size:11px;word-break:break-all;max-width:220px;}
.row-fail td:first-child{border-left:3px solid var(--fail);}
.row-pass td:first-child{border-left:3px solid var(--pass);}
.row-warn td:first-child{border-left:3px solid var(--warn);}
.row-info td:first-child{border-left:3px solid var(--info);}
.row-error td:first-child{border-left:3px solid var(--err);}
.badge{display:inline-block;padding:2px 9px;border-radius:20px;font-size:11px;font-weight:700;}
.badge.pass{background:rgba(46,204,113,.15);color:var(--pass);}
.badge.fail{background:rgba(231,76,60,.15);color:var(--fail);}
.badge.warn{background:rgba(243,156,18,.15);color:var(--warn);}
.badge.info{background:rgba(52,152,219,.15);color:var(--info);}
.badge.error{background:rgba(149,165,166,.15);color:var(--err);}
.fix{font-size:11px;color:var(--txt2);font-family:monospace;margin-top:4px;background:rgba(255,255,255,.04);border-left:2px solid var(--border);padding:4px 8px;border-radius:0 4px 4px 0;}
footer{text-align:center;padding:20px;color:var(--txt2);font-size:11px;border-top:1px solid var(--border);}
</style></head>
<body>
<header>
  <h1>CIS Oracle Database 19c Benchmark v2.0.0 -- File System Audit (Windows)</h1>
  <p>Generated: $now &nbsp;|&nbsp; Host: $hostN &nbsp;|&nbsp; Checks: $totalChecks</p>
</header>
<div class="kpi">
  <div class="kpi-card score"><div class="val">${score}%</div><div class="lbl">Score</div></div>
  <div class="kpi-card pass"><div class="val">$($Script:PassCount)</div><div class="lbl">Pass</div></div>
  <div class="kpi-card fail"><div class="val">$($Script:FailCount)</div><div class="lbl">Fail</div></div>
  <div class="kpi-card warn"><div class="val">$($Script:WarnCount)</div><div class="lbl">Warn</div></div>
  <div class="kpi-card"><div class="val" style="color:var(--err)">$($Script:ErrorCount)</div><div class="lbl">Error</div></div>
  <div class="kpi-card"><div class="val">$($Script:InfoCount)</div><div class="lbl">Info</div></div>
</div>
<div class="sec-grid">$cardsJoined</div>
<div class="toolbar">
  <input id="srch" type="text" placeholder="Search..." oninput="filt()">
  <button class="btn active"   id="btn-ALL"  onclick="sf('ALL')">All ($totalChecks)</button>
  <button class="btn fail-btn" id="btn-FAIL" onclick="sf('FAIL')">FAIL ($($Script:FailCount))</button>
  <button class="btn pass-btn" id="btn-PASS" onclick="sf('PASS')">PASS ($($Script:PassCount))</button>
  <button class="btn warn-btn" id="btn-WARN" onclick="sf('WARN')">WARN ($($Script:WarnCount))</button>
</div>
<div class="wrap">
<table>
  <thead><tr>
    <th>ID</th><th>Section</th><th style="min-width:280px">Check</th>
    <th>Status</th><th>Expected</th><th>Actual</th><th style="min-width:220px">Remediation</th>
  </tr></thead>
  <tbody id="tb">$rowsJoined</tbody>
</table>
</div>
<footer>CIS Oracle Database 19c Benchmark v2.0.0 -- File System Audit (Windows) -- $dated</footer>
<script>
var cur='ALL';
function sf(f){cur=f;document.querySelectorAll('.btn').forEach(function(b){b.classList.remove('active');});
  document.getElementById('btn-'+f).classList.add('active');filt();}
function filt(){var q=(document.getElementById('srch').value||'').toLowerCase();
  document.querySelectorAll('#tb tr').forEach(function(r){
    var ok=cur==='ALL'||r.classList.contains('row-'+cur.toLowerCase());
    r.style.display=(ok&&(!q||r.textContent.toLowerCase().indexOf(q)>=0))?'':'none';});}
</script>
</body></html>
"@

    $html | Out-File -FilePath $ReportPath -Encoding utf8 -NoNewline
    Write-Host "`n  Report: $ReportPath" -ForegroundColor Green
}

if (-not $Report) {
    $ts     = Get-Date -Format 'yyyyMMdd_HHmmss'
    $Report = ".\cis_oracle19c_fs_$ts.html"
}

Clear-Host
Write-Banner

Write-Host "  Host         : $env:COMPUTERNAME" -ForegroundColor Cyan
Write-Host "  ORACLE_HOME  : $(if ($env:ORACLE_HOME) { $env:ORACLE_HOME } else { '(not set)' })" -ForegroundColor Cyan
Write-Host "  TNS_ADMIN    : $(if ($env:TNS_ADMIN)   { $env:TNS_ADMIN   } else { '(not set)' })" -ForegroundColor Cyan
Write-Host "  Report path  : $Report`n"            -ForegroundColor Gray

Test-Section21 $ListenerOra
Test-Section22 $SqlnetOra

$total = $Script:PassCount + $Script:FailCount + $Script:WarnCount
$score = if ($total -gt 0) { [math]::Round($Script:PassCount / $total * 100, 1) } else { 0 }
$sc    = if ($score -ge 80) { 'Green' } elseif ($score -ge 50) { 'Yellow' } else { 'Red' }

Write-Host ""
Write-Host "  $('=' * 70)" -ForegroundColor Cyan
Write-Host "  AUDIT COMPLETE" -ForegroundColor Cyan
Write-Host "  $('=' * 70)" -ForegroundColor Cyan
Write-Host "  Total Checks : $($Script:Results.Count)"
Write-Host "  PASS         : $($Script:PassCount)"  -ForegroundColor Green
Write-Host "  FAIL         : $($Script:FailCount)"  -ForegroundColor Red
Write-Host "  WARN/ERROR   : $($Script:WarnCount + $Script:ErrorCount)" -ForegroundColor Yellow
Write-Host "  Score        : ${score}% ($($Script:PassCount)/$total)" -ForegroundColor $sc
Write-Host ""

Export-HtmlReport $Report
