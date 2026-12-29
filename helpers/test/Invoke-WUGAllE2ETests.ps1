<#
.SYNOPSIS
    Master E2E test runner for all WhatsUpGoldPS test suites.

.DESCRIPTION
    Runs every E2E test suite, captures pass/fail results with timing,
    categorises them as "Core Module" or "Helpers", and produces a unified
    HTML dashboard using Test-Dashboard-Template.html.

    Test suites:
      Core Module
        - Module Cmdlets      (Invoke-WUGModuleTest.ps1)
        - Credential API      (Invoke-WUGCredentialE2ETest.ps1)

      Helpers
        - Discovery Framework (Invoke-WUGDiscoveryHelperTest.ps1)
        - Discovery Providers (Invoke-WUGDiscoveryE2ETest.ps1)
        - Geolocation         (Invoke-WUGGeomapTest.ps1)
        - Live Protocol       (Invoke-ProtocolE2ETest.ps1)

    WUG server credentials are resolved from the DPAPI vault
    (WUG.Server or WUG.192.168.74.74). When no vault entry exists
    and -NonInteractive is set, suites that require a WUG connection
    are skipped automatically.

.PARAMETER Category
    Run only the specified category. Default: both.

.PARAMETER IncludeSuite
    Run only the named suite(s). Tab-completes to all known names.

.PARAMETER ExcludeSuite
    Skip the named suite(s).

.PARAMETER NonInteractive
    Skip any suite that would require interactive prompts.

.PARAMETER OpenReport
    Open the unified HTML dashboard in the default browser.

.PARAMETER OutputPath
    Directory for the unified report. Default: $env:TEMP\AllE2ETests.

.EXAMPLE
    .\Invoke-WUGAllE2ETests.ps1 -NonInteractive -OpenReport

.EXAMPLE
    .\Invoke-WUGAllE2ETests.ps1 -Category Helpers -OpenReport

.EXAMPLE
    .\Invoke-WUGAllE2ETests.ps1 -IncludeSuite 'Discovery Framework','Discovery Providers'

.NOTES
    Author  : jason@wug.ninja
    Created : 2026-04-19
    Requires: PowerShell 5.1+, Windows (DPAPI vault), WhatsUpGoldPS module
#>
[CmdletBinding()]
param(
    [ValidateSet('All', 'Core Module', 'Helpers')]
    [string]$Category = 'All',

    [ValidateSet('Module Cmdlets', 'Credential API', 'Discovery Framework', 'Discovery Providers', 'Geolocation', 'Live Protocol')]
    [string[]]$IncludeSuite,

    [ValidateSet('Module Cmdlets', 'Credential API', 'Discovery Framework', 'Discovery Providers', 'Geolocation', 'Live Protocol')]
    [string[]]$ExcludeSuite,

    [switch]$NonInteractive,
    [switch]$OpenReport,
    [string]$OutputPath
)

# ============================================================================
#region  Setup
# ============================================================================

$ErrorActionPreference = 'Continue'
$scriptDir   = Split-Path $MyInvocation.MyCommand.Path -Parent
$timestamp   = Get-Date -Format 'yyyyMMdd-HHmmss'

if (-not $OutputPath) { $OutputPath = Join-Path $env:TEMP 'AllE2ETests' }
if (-not (Test-Path $OutputPath)) { New-Item -Path $OutputPath -ItemType Directory -Force | Out-Null }

$masterResults = [System.Collections.Generic.List[PSCustomObject]]::new()
$suiteTimings  = [System.Collections.Generic.List[PSCustomObject]]::new()

# ============================================================================
#region  Load dependencies
# ============================================================================

$discoveryHelpersPath = Join-Path $scriptDir '..\discovery\DiscoveryHelpers.ps1'
if (Test-Path $discoveryHelpersPath) {
    . $discoveryHelpersPath
    Write-Host "  Loaded DiscoveryHelpers.ps1" -ForegroundColor Green
}

# Load module for core tests
$modulePath = Join-Path $scriptDir '..\..\WhatsUpGoldPS.psd1'
if (Test-Path $modulePath) {
    Import-Module $modulePath -Force -ErrorAction SilentlyContinue
}

# ============================================================================
#region  Resolve WUG server credentials from vault
# ============================================================================

$wugServer = $null
$wugCred   = $null

$vaultNames = @('WUG.Server', 'WUG.192.168.74.74')
foreach ($vn in $vaultNames) {
    try {
        $vaultData = Get-DiscoveryCredential -Name $vn -ErrorAction SilentlyContinue
        if ($vaultData) {
            $wugParts = "$vaultData" -split '\|'
            if ($wugParts.Count -ge 5) {
                $wugServer = $wugParts[0]
                $secPw     = ConvertTo-SecureString $wugParts[4] -AsPlainText -Force
                $wugCred   = [PSCredential]::new($wugParts[3], $secPw)
                $secPw     = $null
                Write-Host "  WUG server loaded from vault: $vn ($wugServer)" -ForegroundColor Green
                break
            }
        }
    }
    catch { Write-Verbose "Vault '$vn' read failed: $_" }
}

$hasWUG = $null -ne $wugServer -and $null -ne $wugCred

if (-not $hasWUG -and -not $NonInteractive) {
    Write-Host "  No WUG vault credential found." -ForegroundColor Yellow
    $wugServer = Read-Host "  Enter WhatsUp Gold server hostname or IP (blank to skip WUG tests)"
    if ($wugServer) {
        $wugCred = Get-Credential -Message "Enter WhatsUp Gold credentials"
        $hasWUG  = $true
    }
}

# ============================================================================
#region  Define test suites
# ============================================================================

$allSuites = @(
    # ---------- Core Module ----------
    @{
        Name        = 'Module Cmdlets'
        Category    = 'Core Module'
        Script      = 'Invoke-WUGModuleTest.ps1'
        RequiresWUG = $true
        BuildParams = {
            @{
                ServerUri       = $wugServer
                Credential      = $wugCred
                PassThru        = $true
            }
        }
        MapResult   = {
            param($r)
            [PSCustomObject]@{
                Test   = $r.Cmdlet
                Detail = $r.Endpoint
                Status = $r.Status
                Note   = $r.Detail
            }
        }
    }
    @{
        Name        = 'Credential API'
        Category    = 'Core Module'
        Script      = 'Invoke-WUGCredentialE2ETest.ps1'
        RequiresWUG = $true
        BuildParams = {
            $p = @{}
            if ($wugServer) { $p['WUGServer'] = $wugServer }
            if ($wugCred)   { $p['Credential'] = $wugCred }
            $p
        }
        MapResult   = {
            param($r)
            [PSCustomObject]@{
                Test   = $r.Name
                Detail = $r.Group
                Status = $r.Status
                Note   = $r.Detail
            }
        }
    }

    # ---------- Helpers ----------
    @{
        Name        = 'Discovery Framework'
        Category    = 'Helpers'
        Script      = 'Invoke-WUGDiscoveryHelperTest.ps1'
        RequiresWUG = $false
        BuildParams = { @{} }
        MapResult   = {
            param($r)
            [PSCustomObject]@{
                Test   = $r.Name
                Detail = $r.Group
                Status = $r.Status
                Note   = $r.Detail
            }
        }
    }
    @{
        Name        = 'Discovery Providers'
        Category    = 'Helpers'
        Script      = 'Invoke-WUGDiscoveryE2ETest.ps1'
        RequiresWUG = $false
        BuildParams = { @{ NonInteractive = $true } }
        MapResult   = {
            param($r)
            [PSCustomObject]@{
                Test       = $r.Cmdlet
                Detail     = $r.Endpoint
                Status     = $r.Status
                Note       = $r.Detail
                Duration   = $r.Duration
                DurationMs = $r.DurationMs
            }
        }
    }
    @{
        Name        = 'Geolocation'
        Category    = 'Helpers'
        Script      = 'Invoke-WUGGeomapTest.ps1'
        RequiresWUG = $true
        BuildParams = {
            $p = @{}
            if ($wugServer) { $p['ServerUri']  = $wugServer }
            if ($wugCred)   { $p['Credential'] = $wugCred }
            $p
        }
        MapResult   = {
            param($r)
            [PSCustomObject]@{
                Test   = $r.Cmdlet
                Detail = $r.Endpoint
                Status = $r.Status
                Note   = $r.Detail
            }
        }
    }
    @{
        Name         = 'Live Protocol'
        Category     = 'Helpers'
        Script       = 'Invoke-ProtocolE2ETest.ps1'
        RequiresWUG  = $false
        VaultScope   = 'CurrentUser'
        RequiresVault = @(
            'E2E.Targets',
            'E2E.SNMP.V2',
            'E2E.SNMP.V3',
            'E2E.SSH.Password',
            'E2E.SSH.Key'
        )
        BuildParams = { @{ VaultScope = 'CurrentUser' } }
        MapResult = {
            param($r)
            [PSCustomObject]@{
                Test   = $r.Name
                Detail = $r.Group
                Status = $r.Status
                Note   = $r.Detail
            }
        }
    }
)

# ============================================================================
#region  Filter suites by category / include / exclude
# ============================================================================

$runnableSuites = $allSuites

if ($Category -ne 'All') {
    $runnableSuites = @($runnableSuites | Where-Object { $_.Category -eq $Category })
}
if ($IncludeSuite) {
    $runnableSuites = @($runnableSuites | Where-Object { $_.Name -in $IncludeSuite })
}
if ($ExcludeSuite) {
    $runnableSuites = @($runnableSuites | Where-Object { $_.Name -notin $ExcludeSuite })
}

# ============================================================================
#region  Banner
# ============================================================================

$divider = '=' * 70
Write-Host ""
Write-Host $divider -ForegroundColor Cyan
Write-Host "  WhatsUpGoldPS - Master E2E Test Runner" -ForegroundColor Cyan
Write-Host $divider -ForegroundColor Cyan
Write-Host "  Suites      : $($runnableSuites.Count)" -ForegroundColor White
Write-Host "  WUG Server  : $(if ($hasWUG) { $wugServer } else { '(none)' })" -ForegroundColor $(if ($hasWUG) { 'Green' } else { 'Yellow' })
Write-Host "  Output      : $OutputPath" -ForegroundColor White
Write-Host "  Timestamp   : $timestamp" -ForegroundColor White
Write-Host $divider -ForegroundColor Cyan
Write-Host ""

$overallSW = [System.Diagnostics.Stopwatch]::StartNew()

# ============================================================================
#region  Run each suite
# ============================================================================

$suiteIndex = 0
foreach ($suite in $runnableSuites) {
    $suiteIndex++

    # --- Skip check ---
    if ($suite.RequiresVault) {
        $vaultCheckScope = if ($suite.VaultScope) { $suite.VaultScope } else { 'CurrentUser' }
        $vaultCheckPath = if ($vaultCheckScope -eq 'LocalMachine') {
            Join-Path $env:ProgramData 'WhatsUpGoldPS\Vault'
        } else {
            Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Vault'
        }
        $missingVaultNames = @($suite.RequiresVault | Where-Object {
            -not (Test-Path -LiteralPath (Join-Path $vaultCheckPath "$_.cred") -PathType Leaf)
        })
        if ($missingVaultNames.Count -gt 0) {
            Write-Host "  [$suiteIndex/$($runnableSuites.Count)] $($suite.Name)" -ForegroundColor White -NoNewline
            Write-Host "  SKIPPED (missing live protocol vault entries)" -ForegroundColor Yellow
            $suiteTimings.Add([PSCustomObject]@{
                Suite      = $suite.Name
                Category   = $suite.Category
                Status     = 'Skipped'
                Pass       = 0
                Fail       = 0
                Skip       = 1
                Total      = 0
                Duration   = '-'
                DurationMs = 0
            })
            $masterResults.Add([PSCustomObject]@{
                Category   = $suite.Category
                Suite      = $suite.Name
                Test       = '(suite skipped)'
                Detail     = 'Missing live protocol vault entries'
                Status     = 'Skipped'
                Duration   = '-'
                DurationMs = 0
                Note       = "Missing: $($missingVaultNames -join ', ')"
            })
            continue
        }
    }

    if ($suite.RequiresWUG -and -not $hasWUG) {
        Write-Host "  [$suiteIndex/$($runnableSuites.Count)] $($suite.Name)" -ForegroundColor White -NoNewline
        Write-Host "  SKIPPED (no WUG server)" -ForegroundColor Yellow
        $suiteTimings.Add([PSCustomObject]@{
            Suite     = $suite.Name
            Category  = $suite.Category
            Status    = 'Skipped'
            Pass      = 0
            Fail      = 0
            Skip      = 1
            Total     = 0
            Duration  = '-'
            DurationMs = 0
        })
        $masterResults.Add([PSCustomObject]@{
            Category   = $suite.Category
            Suite      = $suite.Name
            Test       = '(suite skipped)'
            Detail     = 'No WUG server credentials available'
            Status     = 'Skipped'
            Duration   = '-'
            DurationMs = 0
            Note       = ''
        })
        continue
    }

    Write-Host ""
    Write-Host "  [$suiteIndex/$($runnableSuites.Count)] $($suite.Category) / $($suite.Name)" -ForegroundColor Cyan
    Write-Host "  $('-' * 50)" -ForegroundColor DarkCyan

    $scriptPath = Join-Path $scriptDir $suite.Script
    if (-not (Test-Path $scriptPath)) {
        Write-Host "    Script not found: $scriptPath" -ForegroundColor Red
        $suiteTimings.Add([PSCustomObject]@{
            Suite      = $suite.Name
            Category   = $suite.Category
            Status     = 'Fail'
            Pass       = 0
            Fail       = 1
            Skip       = 0
            Total      = 0
            Duration   = '-'
            DurationMs = 0
        })
        $masterResults.Add([PSCustomObject]@{
            Category   = $suite.Category
            Suite      = $suite.Name
            Test       = '(script missing)'
            Detail     = $suite.Script
            Status     = 'Fail'
            Duration   = '-'
            DurationMs = 0
            Note       = "Suite script not found: $scriptPath"
        })
        continue
    }

    # Build parameters
    $previousSuiteVaultScope = $env:WUG_VAULT_SCOPE
    if ($suite.VaultScope) {
        $env:WUG_VAULT_SCOPE = $suite.VaultScope
    }
    $params = & $suite.BuildParams

    # Run with timing
    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $suiteError = $null
    $rawOutput  = $null

    try {
        $rawOutput = & $scriptPath @params 2>&1
    }
    catch {
        $suiteError = $_.Exception.Message
    }
    if ($previousSuiteVaultScope) {
        $env:WUG_VAULT_SCOPE = $previousSuiteVaultScope
    }
    elseif (Test-Path -LiteralPath Env:WUG_VAULT_SCOPE) {
        Remove-Item -LiteralPath Env:WUG_VAULT_SCOPE -ErrorAction SilentlyContinue
    }

    $sw.Stop()
    $elapsedMs = $sw.ElapsedMilliseconds
    if ($elapsedMs -ge 60000) {
        $elapsed = '{0:0}m {1:0}s' -f [Math]::Floor($elapsedMs / 60000), [Math]::Floor(($elapsedMs % 60000) / 1000)
    }
    elseif ($elapsedMs -ge 1000) {
        $elapsed = '{0:0.0}s' -f ($elapsedMs / 1000)
    }
    else {
        $elapsed = "${elapsedMs}ms"
    }

    # Extract PSCustomObjects with a Status property (test results)
    $suiteResults = @()
    if ($rawOutput) {
        $suiteResults = @($rawOutput | Where-Object {
            $_ -is [PSCustomObject] -and $_.PSObject.Properties['Status']
        })
    }

    if ($suiteError -and $suiteResults.Count -eq 0) {
        # Suite crashed
        Write-Host "    CRASHED: $suiteError" -ForegroundColor Red
        $suiteTimings.Add([PSCustomObject]@{
            Suite      = $suite.Name
            Category   = $suite.Category
            Status     = 'Fail'
            Pass       = 0
            Fail       = 1
            Skip       = 0
            Total      = 0
            Duration   = $elapsed
            DurationMs = $elapsedMs
        })
        $masterResults.Add([PSCustomObject]@{
            Category   = $suite.Category
            Suite      = $suite.Name
            Test       = '(suite error)'
            Detail     = ''
            Status     = 'Fail'
            Duration   = $elapsed
            DurationMs = $elapsedMs
            Note       = $suiteError
        })
        continue
    }

    # Map results to common format
    $mapped = @()
    foreach ($r in $suiteResults) {
        $m = & $suite.MapResult $r
        $mapped += $m
    }
    if ($suiteError) {
        $mapped += [PSCustomObject]@{
            Test   = '(suite error)'
            Detail = ''
            Status = 'Fail'
            Note   = $suiteError
        }
    }
    elseif ($mapped.Count -eq 0) {
        $mapped += [PSCustomObject]@{
            Test   = '(no test results)'
            Detail = ''
            Status = 'Skipped'
            Note   = 'Suite produced no test result objects.'
        }
    }

    # Calculate suite-level stats
    $sPass = @($mapped | Where-Object { $_.Status -eq 'Pass' }).Count
    $sFail = @($mapped | Where-Object { $_.Status -eq 'Fail' }).Count
    $sSkip = @($mapped | Where-Object { $_.Status -eq 'Skipped' }).Count
    $sTotal = $mapped.Count

    $suiteStatus = if ($sFail -gt 0) { 'Fail' } elseif ($sPass -gt 0) { 'Pass' } else { 'Skipped' }
    $statusColor = switch ($suiteStatus) { 'Pass' { 'Green' } 'Fail' { 'Red' } default { 'Yellow' } }

    Write-Host "    $suiteStatus" -ForegroundColor $statusColor -NoNewline
    Write-Host "  ($sPass pass, $sFail fail, $sSkip skip, $elapsed)" -ForegroundColor Gray

    $suiteTimings.Add([PSCustomObject]@{
        Suite      = $suite.Name
        Category   = $suite.Category
        Status     = $suiteStatus
        Pass       = $sPass
        Fail       = $sFail
        Skip       = $sSkip
        Total      = $sTotal
        Duration   = $elapsed
        DurationMs = $elapsedMs
    })

    # Add to master results with Category/Suite tags and suite-level timing
    $perTestMs = if ($sTotal -gt 0) { [Math]::Round($elapsedMs / $sTotal) } else { $elapsedMs }
    foreach ($m in $mapped) {
        $dur   = if ($m.PSObject.Properties['Duration']   -and $m.Duration)   { $m.Duration }   else { '' }
        $durMs = if ($m.PSObject.Properties['DurationMs'] -and $m.DurationMs) { $m.DurationMs } else { 0 }
        $masterResults.Add([PSCustomObject]@{
            Category   = $suite.Category
            Suite      = $suite.Name
            Test       = $m.Test
            Detail     = $m.Detail
            Status     = $m.Status
            Duration   = $dur
            DurationMs = $durMs
            Note       = $m.Note
        })
    }
}

$overallSW.Stop()
$overallMs = $overallSW.ElapsedMilliseconds
if ($overallMs -ge 60000) {
    $overallElapsed = '{0:0}m {1:0}s' -f [Math]::Floor($overallMs / 60000), [Math]::Floor(($overallMs % 60000) / 1000)
}
else {
    $overallElapsed = '{0:0.0}s' -f ($overallMs / 1000)
}

# ============================================================================
#region  Console Summary
# ============================================================================

Write-Host ""
Write-Host $divider -ForegroundColor Cyan
Write-Host "  MASTER RESULTS SUMMARY" -ForegroundColor Cyan
Write-Host $divider -ForegroundColor Cyan
Write-Host ""

# Per-suite summary
foreach ($st in $suiteTimings) {
    $icon  = switch ($st.Status) { 'Pass' { '[+]' } 'Fail' { '[-]' } 'Skipped' { '[ ]' } default { '[?]' } }
    $color = switch ($st.Status) { 'Pass' { 'Green' } 'Fail' { 'Red' } 'Skipped' { 'DarkGray' } default { 'Yellow' } }
    Write-Host "  $icon " -ForegroundColor $color -NoNewline
    Write-Host ("{0,-14}" -f $st.Category) -ForegroundColor Gray -NoNewline
    Write-Host ("{0,-25}" -f $st.Suite) -ForegroundColor White -NoNewline
    Write-Host ("{0,4} pass  " -f $st.Pass) -ForegroundColor Green -NoNewline
    Write-Host ("{0,3} fail  " -f $st.Fail) -ForegroundColor $(if ($st.Fail -gt 0) { 'Red' } else { 'Green' }) -NoNewline
    Write-Host ("{0,3} skip  " -f $st.Skip) -ForegroundColor Yellow -NoNewline
    Write-Host ("{0,10}" -f $st.Duration) -ForegroundColor Gray
}

Write-Host ""

$totalPass = @($masterResults | Where-Object { $_.Status -eq 'Pass' }).Count
$totalFail = @($masterResults | Where-Object { $_.Status -eq 'Fail' }).Count
$totalSkip = @($masterResults | Where-Object { $_.Status -eq 'Skipped' }).Count
$totalAll  = @($masterResults).Count

$overallStatus = if ($totalFail -gt 0) { 'FAIL' } else { 'PASS' }
$overallColor  = if ($totalFail -gt 0) { 'Red' } else { 'Green' }

Write-Host "  OVERALL: $overallStatus  |  Total: $totalAll  |  Pass: $totalPass  |  Fail: $totalFail  |  Skip: $totalSkip  |  Time: $overallElapsed" -ForegroundColor $overallColor
Write-Host ""

# Show failed tests
if ($totalFail -gt 0) {
    Write-Host "  FAILED TESTS:" -ForegroundColor Red
    $masterResults | Where-Object { $_.Status -eq 'Fail' } | ForEach-Object {
        Write-Host "    [$($_.Suite)] $($_.Test): $($_.Note)" -ForegroundColor Red
    }
    Write-Host ""
}

# ============================================================================
#region  Generate unified HTML dashboard
# ============================================================================

# Build data JSON
$dataRows = @($masterResults | Select-Object Category, Suite, Test, Detail, Status, Duration, DurationMs, Note)
$dataJson = ConvertTo-Json -InputObject $dataRows -Depth 5 -Compress
if ($masterResults.Count -eq 1) { $dataJson = "[$dataJson]" }

# Build suite timings JSON
$timingsData = @($suiteTimings | Select-Object Suite, Category, Status, Pass, Fail, Skip, Total, Duration, DurationMs)
$timingsJson = ConvertTo-Json -InputObject $timingsData -Depth 5 -Compress
if ($suiteTimings.Count -eq 1) { $timingsJson = "[$timingsJson]" }

# Build failed tests panel HTML
$failedPanelHtml = ''
$failedRows = @($masterResults | Where-Object { $_.Status -eq 'Fail' })
if ($failedRows.Count -gt 0) {
    $failedPanelHtml = @"
    <div class="card border-danger mb-3" id="failedPanel">
      <div class="card-header bg-danger text-white d-flex justify-content-between align-items-center" data-bs-toggle="collapse" data-bs-target="#failedBody" role="button">
        <span><i class="bi bi-exclamation-triangle-fill me-2"></i>Failed Tests ($($failedRows.Count))</span>
        <i class="bi bi-chevron-down" id="failedChevron"></i>
      </div>
      <div class="collapse show" id="failedBody">
        <div class="list-group list-group-flush">
"@
    foreach ($fr in $failedRows) {
        $escapedNote = [System.Web.HttpUtility]::HtmlEncode($fr.Note)
        $escapedTest = [System.Web.HttpUtility]::HtmlEncode($fr.Test)
        $escapedDetail = [System.Web.HttpUtility]::HtmlEncode($fr.Detail)
        $failedPanelHtml += @"
          <div class="list-group-item list-group-item-danger">
            <div class="d-flex justify-content-between align-items-start">
              <div>
                <span class="badge bg-secondary me-1">$([System.Web.HttpUtility]::HtmlEncode($fr.Suite))</span>
                <strong>$escapedTest</strong>
                <small class="text-muted ms-2">$escapedDetail</small>
              </div>
            </div>
            <div class="mt-1"><code class="text-danger">$escapedNote</code></div>
          </div>
"@
    }
    $failedPanelHtml += @"
        </div>
      </div>
    </div>
"@
}

$reportTitle = "WhatsUpGoldPS Master E2E Results - $timestamp"
$updateTime  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')

$html = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1,shrink-to-fit=no">
    <title>$reportTitle</title>
    <link rel="icon" type="image/x-icon" href="https://wug.ninja/favicon.ico">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap/dist/css/bootstrap.min.css">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-table/dist/bootstrap-table.min.css">
    <link rel="stylesheet" href="https://cdn.jsdelivr.net/npm/bootstrap-icons/font/bootstrap-icons.min.css">
    <script src="https://cdn.jsdelivr.net/npm/jquery/dist/jquery.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/@popperjs/core/dist/umd/popper.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap/dist/js/bootstrap.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/bootstrap-table/dist/bootstrap-table.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/file-saver/dist/FileSaver.min.js"></script>
    <script src="https://cdn.jsdelivr.net/npm/xlsx/dist/xlsx.full.min.js"></script>
    <style>
        body { background-color: #1a1a2e; color: #e0e0e0; font-family: 'Segoe UI', system-ui, sans-serif; }
        .summary-card { border-left: 4px solid; cursor: pointer; transition: box-shadow .15s, transform .1s; user-select: none; min-width: 90px; background: #16213e; border-radius: 8px; }
        .summary-card:hover { box-shadow: 0 4px 12px rgba(0,0,0,.3); transform: translateY(-2px); }
        .summary-card.active-filter { box-shadow: 0 0 0 2px #4cc9f0; }
        .card-total  { border-left-color: #a0a0b0; }
        .card-green  { border-left-color: #06d6a0; }
        .card-red    { border-left-color: #ef476f; }
        .card-orange { border-left-color: #ffd166; }
        .summary-card .text-muted { color: #8888aa !important; }
        .summary-card h4 { margin-bottom: 0; }
        .val-total  { color: #c0c0d0; }
        .val-green  { color: #06d6a0; font-weight: 700; }
        .val-red    { color: #ef476f; font-weight: 700; }
        .val-orange { color: #ffd166; font-weight: 700; }

        .card { background: #16213e; border-color: #2a2a4a; }
        .card-header { border-bottom-color: #2a2a4a; }

        /* Suite table */
        .suite-table { width: 100%; }
        .suite-table th { background: #0f3460; color: #e0e0e0; padding: 8px 12px; font-weight: 600; font-size: 0.85rem; text-transform: uppercase; letter-spacing: 0.5px; }
        .suite-table td { padding: 8px 12px; border-top: 1px solid #2a2a4a; color: #e0e0e0; }
        .suite-row { cursor: pointer; transition: background .15s; }
        .suite-row:hover { background: #1a3a6a !important; }
        .suite-row.active { background: #1a3a6a !important; box-shadow: inset 3px 0 0 #4cc9f0; }
        .suite-row td:first-child { border-left: 3px solid transparent; }
        .suite-row.active td:first-child { border-left-color: #4cc9f0; }

        /* Badges */
        .badge-pass    { background: #06d6a0; color: #1a1a2e; }
        .badge-fail    { background: #ef476f; color: #fff; }
        .badge-skip    { background: #ffd166; color: #1a1a2e; }
        .badge-unknown { background: #6c757d; }

        /* Failed panel */
        #failedPanel { border-color: #ef476f !important; }
        #failedPanel .card-header { background: #ef476f !important; }
        #failedPanel .list-group-item { background: #2a1525; border-color: #3a2535; color: #e0e0e0; }
        #failedPanel code { color: #ff8fa3 !important; background: none; font-size: 0.9rem; }

        /* Bootstrap-table dark overrides */
        .table { color: #e0e0e0; --bs-table-bg: #16213e; --bs-table-striped-bg: #1a2744; --bs-table-hover-bg: #1a3a6a; --bs-table-border-color: #2a2a4a; }
        .table thead th { background: #0f3460 !important; color: #e0e0e0; border-color: #2a2a4a; }
        .fixed-table-toolbar .search input { background: #16213e; color: #e0e0e0; border-color: #2a2a4a; }
        .fixed-table-toolbar .btn { background: #0f3460; color: #e0e0e0; border-color: #2a2a4a; }
        .fixed-table-toolbar .btn:hover { background: #1a3a6a; }
        .fixed-table-pagination .page-link { background: #16213e; color: #e0e0e0; border-color: #2a2a4a; }
        .fixed-table-pagination .page-item.active .page-link { background: #4cc9f0; border-color: #4cc9f0; color: #1a1a2e; }
        .dropdown-menu { background: #16213e; border-color: #2a2a4a; }
        .dropdown-item { color: #e0e0e0; }
        .dropdown-item:hover { background: #1a3a6a; color: #fff; }
        caption { background: #0f3460 !important; }
        caption h6 { color: #e0e0e0 !important; }

        .status-green  { color: #06d6a0; font-weight: 600; }
        .status-red    { color: #ef476f; font-weight: 600; }
        .status-orange { color: #ffd166; font-weight: 600; }
        .status-grey   { color: #8888aa; font-weight: 600; }
        .status-dot    { display: inline-block; width: 10px; height: 10px; border-radius: 50%; margin-right: 6px; }
        .dot-green     { background-color: #06d6a0; }
        .dot-red       { background-color: #ef476f; }
        .dot-orange    { background-color: #ffd166; }
        .dot-grey      { background-color: #8888aa; }

        .note-cell { max-width: 400px; word-break: break-word; }
        .note-fail { color: #ff8fa3; font-family: 'Cascadia Code', 'Fira Code', monospace; font-size: 0.85rem; }

        .row-counter { font-size: 0.85rem; color: #8888aa; padding: 6px 0; white-space: nowrap; }
        .fixed-table-toolbar { display: flex; align-items: center; gap: 8px; padding: 4px 0; }
        .fixed-table-toolbar > .row-counter { flex: 1; order: 1; }
        .fixed-table-toolbar > .search { order: 2; }
        .fixed-table-toolbar > .columns { order: 3; }

        .progress { background: #2a2a4a; height: 6px; border-radius: 3px; }
        .progress-bar-pass { background: #06d6a0; }
        .progress-bar-fail { background: #ef476f; }
        .progress-bar-skip { background: #ffd166; }
    </style>
</head>
<body>
<div class="container-fluid p-3">
    <!-- Header -->
    <div class="d-flex justify-content-between align-items-center mb-3">
        <h5 class="mb-0" style="color:#4cc9f0"><i class="bi bi-clipboard2-pulse me-2"></i>$reportTitle</h5>
        <small class="text-muted">$updateTime</small>
    </div>

    <!-- Summary Cards -->
    <div class="row mb-3 g-2">
        <div class="col" id="filterTotal" style="max-width:16%">
            <div class="card summary-card card-total h-100"><div class="card-body py-2 px-3">
                <div class="text-muted small">Total Tests</div><h4 id="totalTests" class="mb-0 val-total">0</h4>
            </div></div>
        </div>
        <div class="col" id="filterPass" style="max-width:16%">
            <div class="card summary-card card-green h-100"><div class="card-body py-2 px-3">
                <div class="text-muted small">Passed</div><h4 id="passTests" class="mb-0 val-green">0</h4>
            </div></div>
        </div>
        <div class="col" id="filterFail" style="max-width:16%">
            <div class="card summary-card card-red h-100"><div class="card-body py-2 px-3">
                <div class="text-muted small">Failed</div><h4 id="failTests" class="mb-0 val-red">0</h4>
            </div></div>
        </div>
        <div class="col" id="filterSkipped" style="max-width:16%">
            <div class="card summary-card card-orange h-100"><div class="card-body py-2 px-3">
                <div class="text-muted small">Skipped</div><h4 id="skipTests" class="mb-0 val-orange">0</h4>
            </div></div>
        </div>
    </div>

    <!-- Failed Tests Panel -->
    $failedPanelHtml

    <!-- Suite Timing Summary -->
    <div class="card mb-3">
      <div class="card-header bg-dark text-white d-flex justify-content-between align-items-center" data-bs-toggle="collapse" data-bs-target="#suiteSummary" role="button">
        <span><i class="bi bi-speedometer2 me-2"></i>Suite Timing Summary (Total: $overallElapsed) <small class="ms-2 text-muted">click a row to filter</small></span>
        <i class="bi bi-chevron-down" id="suiteChevron"></i>
      </div>
      <div class="collapse show" id="suiteSummary">
        <div class="card-body p-0">
          <table class="suite-table" id="suiteTable">
            <thead><tr><th>Category</th><th>Suite</th><th>Pass</th><th>Fail</th><th>Skip</th><th>Total</th><th style="width:120px">Progress</th><th>Duration</th><th>Status</th></tr></thead>
            <tbody id="suiteTableBody"></tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- Detail Table -->
    <div class="card">
      <div class="card-header d-flex justify-content-between align-items-center" style="background:#0f3460">
        <span class="text-white"><i class="bi bi-table me-2"></i>All Test Results <span id="suiteFilterLabel" class="badge bg-info ms-2" style="display:none"></span></span>
        <button class="btn btn-sm btn-outline-light" id="clearSuiteFilter" style="display:none"><i class="bi bi-x-lg me-1"></i>Clear filter</button>
      </div>
      <table id="table" data-classes="table table-striped table-bordered table-hover table-sm caption-top"
          data-show-toggle="true" data-show-columns="true" data-search="true"
          data-pagination="true" data-page-size="50" data-page-list="[25, 50, 100, 200, All]"
          data-sort-name="Status" data-sort-order="asc">
      </table>
    </div>
</div>

<script type="text/javascript">
var `$table = `$('#table'), allData = [], activeFilter = null, activeSuiteFilter = null;
var suiteTimings = $timingsJson;

function escapeHtml(t) { if(t==null)return''; return String(t).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&#039;'); }

function formatTestStatus(value, row) {
    if (!value) return '<span class="status-grey"><span class="status-dot dot-grey"></span>Unknown</span>';
    var v = String(value).toLowerCase();
    if (v==='pass'||v==='passed') return '<span class="status-green"><span class="status-dot dot-green"></span>' + escapeHtml(value) + '</span>';
    if (v==='fail'||v==='failed') return '<span class="status-red"><span class="status-dot dot-red"></span>' + escapeHtml(value) + '</span>';
    if (v==='skipped'||v==='skip') return '<span class="status-orange"><span class="status-dot dot-orange"></span>' + escapeHtml(value) + '</span>';
    return '<span class="status-grey"><span class="status-dot dot-grey"></span>' + escapeHtml(value) + '</span>';
}

function formatNote(value, row) {
    if (!value) return '';
    var s = String(row.Status||'').toLowerCase();
    if (s==='fail'||s==='failed') return '<span class="note-fail">' + escapeHtml(value) + '</span>';
    return '<span class="note-cell">' + escapeHtml(value) + '</span>';
}

function durationSorter(a, b, rowA, rowB) {
    var msA = (rowA && rowA.DurationMs) ? Number(rowA.DurationMs) : 0;
    var msB = (rowB && rowB.DurationMs) ? Number(rowB.DurationMs) : 0;
    return msA - msB;
}

function computeSummary(data) {
    var pass=0, fail=0, skip=0;
    data.forEach(function(r) {
        var s = String(r.Status||'').toLowerCase();
        if (s==='pass'||s==='passed') pass++; else if (s==='fail'||s==='failed') fail++; else if (s==='skipped'||s==='skip') skip++;
    });
    `$('#totalTests').text(data.length); `$('#passTests').text(pass); `$('#failTests').text(fail); `$('#skipTests').text(skip);
}

function getFilteredData() {
    var data = allData;
    if (activeSuiteFilter) {
        data = data.filter(function(r) { return r.Suite === activeSuiteFilter; });
    }
    if (activeFilter) {
        data = data.filter(function(r) {
            var s = String(r.Status||'').toLowerCase();
            switch(activeFilter) { case 'pass': return s==='pass'||s==='passed'; case 'fail': return s==='fail'||s==='failed'; case 'skipped': return s==='skipped'||s==='skip'; default: return true; }
        });
    }
    return data;
}

function applyFilters() {
    var data = getFilteredData();
    `$table.bootstrapTable('load', data);
}

function toggleStatusFilter(filterName) {
    if (activeFilter === filterName) { activeFilter = null; `$('.summary-card').removeClass('active-filter'); }
    else { activeFilter = filterName; `$('.summary-card').removeClass('active-filter'); `$('#filter' + filterName.charAt(0).toUpperCase() + filterName.slice(1) + ' .summary-card').addClass('active-filter'); }
    applyFilters();
}

function toggleSuiteFilter(suiteName) {
    if (activeSuiteFilter === suiteName) {
        activeSuiteFilter = null;
        `$('.suite-row').removeClass('active');
        `$('#suiteFilterLabel').hide(); `$('#clearSuiteFilter').hide();
    } else {
        activeSuiteFilter = suiteName;
        `$('.suite-row').removeClass('active');
        `$('.suite-row[data-suite="' + suiteName + '"]').addClass('active');
        `$('#suiteFilterLabel').text(suiteName).show(); `$('#clearSuiteFilter').show();
    }
    applyFilters();
}

function buildSuiteTable() {
    var tbody = `$('#suiteTableBody');
    suiteTimings.forEach(function(st) {
        var badgeClass = st.Status==='Pass' ? 'badge-pass' : st.Status==='Fail' ? 'badge-fail' : 'badge-skip';
        var total = st.Pass + st.Fail + st.Skip;
        var pctPass = total > 0 ? (st.Pass/total*100) : 0;
        var pctFail = total > 0 ? (st.Fail/total*100) : 0;
        var pctSkip = total > 0 ? (st.Skip/total*100) : 0;
        var passColor = st.Pass > 0 ? '#06d6a0' : '#8888aa';
        var failColor = st.Fail > 0 ? '#ef476f' : '#8888aa';
        var skipColor = st.Skip > 0 ? '#ffd166' : '#8888aa';
        tbody.append(
            '<tr class="suite-row" data-suite="' + escapeHtml(st.Suite) + '">' +
            '<td>' + escapeHtml(st.Category) + '</td>' +
            '<td><strong>' + escapeHtml(st.Suite) + '</strong></td>' +
            '<td style="color:' + passColor + '">' + st.Pass + '</td>' +
            '<td style="color:' + failColor + '">' + st.Fail + '</td>' +
            '<td style="color:' + skipColor + '">' + st.Skip + '</td>' +
            '<td>' + st.Total + '</td>' +
            '<td><div class="progress"><div class="progress-bar progress-bar-pass" style="width:' + pctPass + '%"></div><div class="progress-bar progress-bar-fail" style="width:' + pctFail + '%"></div><div class="progress-bar progress-bar-skip" style="width:' + pctSkip + '%"></div></div></td>' +
            '<td>' + escapeHtml(st.Duration) + '</td>' +
            '<td><span class="badge ' + badgeClass + '">' + escapeHtml(st.Status) + '</span></td>' +
            '</tr>'
        );
    });
}

// Export helpers
function getExportRows() { return `$table.bootstrapTable('getData', { useCurrentPage:false, includeHiddenRows:true }); }
function downloadBlob(c,f,m) { saveAs(new Blob([c],{type:m}),f); }
function escapeCsvValue(v) { var s=String(v==null?'':v); return (s.indexOf('"')!==-1||s.indexOf(',')!==-1||s.indexOf('\n')!==-1)?'"'+s.replace(/"/g,'""')+'"':s; }
function exportCsv(rows) { if(!rows.length)return; var h=Object.keys(rows[0]),l=[h.join(',')]; rows.forEach(function(r){l.push(h.map(function(k){return escapeCsvValue(r[k]);}).join(','));}); downloadBlob(l.join('\r\n'),'test_results.csv','text/csv;charset=utf-8'); }
function exportJson(rows) { downloadBlob(JSON.stringify(rows,null,2),'test_results.json','application/json;charset=utf-8'); }
function exportXlsx(rows) { if(!rows.length)return; var ws=XLSX.utils.json_to_sheet(rows),wb=XLSX.utils.book_new(); XLSX.utils.book_append_sheet(wb,ws,'TestResults'); XLSX.writeFile(wb,'test_results.xlsx'); }

`$(function () {
    // Init bootstrap-table
    `$table.bootstrapTable({
        columns: [
            { field:'Category', title:'Category', sortable:true, searchable:true },
            { field:'Suite', title:'Suite', sortable:true, searchable:true },
            { field:'Test', title:'Test', sortable:true, searchable:true },
            { field:'Detail', title:'Detail', sortable:true, searchable:true },
            { field:'Status', title:'Status', sortable:true, searchable:true, formatter: formatTestStatus },
            { field:'Duration', title:'Duration', sortable:true, sorter: durationSorter },
            { field:'DurationMs', title:'DurationMs', sortable:false, visible:false },
            { field:'Note', title:'Note / Error', sortable:true, searchable:true, formatter: formatNote }
        ],
        data: $dataJson,
        sortName: 'Status',
        sortOrder: 'asc'
    });
    allData = `$table.bootstrapTable('getData');
    computeSummary(allData);
    buildSuiteTable();

    // Summary card filters
    `$('#filterTotal').on('click', function() { toggleStatusFilter('total'); });
    `$('#filterPass').on('click', function() { toggleStatusFilter('pass'); });
    `$('#filterFail').on('click', function() { toggleStatusFilter('fail'); });
    `$('#filterSkipped').on('click', function() { toggleStatusFilter('skipped'); });

    // Suite row click filter
    `$(document).on('click', '.suite-row', function() { toggleSuiteFilter(`$(this).data('suite')); });
    `$('#clearSuiteFilter').on('click', function() { toggleSuiteFilter(activeSuiteFilter); });

    // Collapse chevrons
    `$('#suiteSummary').on('show.bs.collapse', function() { `$('#suiteChevron').removeClass('bi-chevron-right').addClass('bi-chevron-down'); })
                      .on('hide.bs.collapse', function() { `$('#suiteChevron').removeClass('bi-chevron-down').addClass('bi-chevron-right'); });
    `$('#failedBody').on('show.bs.collapse', function() { `$('#failedChevron').removeClass('bi-chevron-right').addClass('bi-chevron-down'); })
                    .on('hide.bs.collapse', function() { `$('#failedChevron').removeClass('bi-chevron-down').addClass('bi-chevron-right'); });

    // Row counter
    var `$toolbar = `$('.fixed-table-toolbar');
    if (`$toolbar.length) {
        `$toolbar.prepend('<span class="row-counter" id="rowCounter"></span>');
        var `$btnGroup = `$toolbar.find('.columns');
        if (`$btnGroup.length) {
            var `$exportBtn = `$('<div class="btn-group"><button type="button" class="btn btn-secondary dropdown-toggle" data-bs-toggle="dropdown"><i class="bi bi-download"></i> Export</button>' +
                '<ul class="dropdown-menu dropdown-menu-end"><li><a class="dropdown-item" href="#" data-type="csv">CSV</a></li><li><a class="dropdown-item" href="#" data-type="json">JSON</a></li><li><a class="dropdown-item" href="#" data-type="xlsx">XLSX</a></li></ul></div>');
            `$btnGroup.append(`$exportBtn);
        }
    }
    function updateRowCounter() {
        var shown = `$table.bootstrapTable('getData').length;
        `$('#rowCounter').text(shown === allData.length ? 'Showing ' + allData.length + ' rows' : 'Showing ' + shown + ' of ' + allData.length + ' rows');
    }
    `$table.on('post-body.bs.table', updateRowCounter);
    `$(document).on('click', '.dropdown-item[data-type]', function(e) {
        e.preventDefault(); var t=`$(this).data('type'), r=getExportRows();
        if (t==='csv') exportCsv(r); else if (t==='json') exportJson(r); else if (t==='xlsx') exportXlsx(r);
    });
    updateRowCounter();
});
</script>
</body>
</html>
"@

$reportPath = Join-Path $OutputPath "MasterE2E-Report-${timestamp}.html"
[System.IO.File]::WriteAllText($reportPath, $html, [System.Text.UTF8Encoding]::new($true))

Write-Host "  Dashboard: $reportPath" -ForegroundColor Green

if ($OpenReport -and (Test-Path $reportPath)) {
    Start-Process $reportPath
}

# ============================================================================
#region  Return results
# ============================================================================

$masterResults

if ($totalFail -gt 0) {
    throw "Master E2E suite failed with $totalFail failed test(s)."
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCNrohO8F0RoBA4
# Uac7fdpTHuxKxq5ZhkoESuHjd3M+DqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
# 5+/bUOIIQBhaMA0GCSqGSIb3DQEBDAUAMGUxCzAJBgNVBAYTAlVTMRUwEwYDVQQK
# EwxEaWdpQ2VydCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xJDAiBgNV
# BAMTG0RpZ2lDZXJ0IEFzc3VyZWQgSUQgUm9vdCBDQTAeFw0yMjA4MDEwMDAwMDBa
# Fw0zMTExMDkyMzU5NTlaMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2Vy
# dCBJbmMxGTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lD
# ZXJ0IFRydXN0ZWQgUm9vdCBHNDCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoC
# ggIBAL/mkHNo3rvkXUo8MCIwaTPswqclLskhPfKK2FnC4SmnPVirdprNrnsbhA3E
# MB/zG6Q4FutWxpdtHauyefLKEdLkX9YFPFIPUh/GnhWlfr6fqVcWWVVyr2iTcMKy
# unWZanMylNEQRBAu34LzB4TmdDttceItDBvuINXJIB1jKS3O7F5OyJP4IWGbNOsF
# xl7sWxq868nPzaw0QF+xembud8hIqGZXV59UWI4MK7dPpzDZVu7Ke13jrclPXuU1
# 5zHL2pNe3I6PgNq2kZhAkHnDeMe2scS1ahg4AxCN2NQ3pC4FfYj1gj4QkXCrVYJB
# MtfbBHMqbpEBfCFM1LyuGwN1XXhm2ToxRJozQL8I11pJpMLmqaBn3aQnvKFPObUR
# WBf3JFxGj2T3wWmIdph2PVldQnaHiZdpekjw4KISG2aadMreSx7nDmOu5tTvkpI6
# nj3cAORFJYm2mkQZK37AlLTSYW3rM9nF30sEAMx9HJXDj/chsrIRt7t/8tWMcCxB
# YKqxYxhElRp2Yn72gLD76GSmM9GJB+G9t+ZDpBi4pncB4Q+UDCEdslQpJYls5Q5S
# UUd0viastkF13nqsX40/ybzTQRESW+UQUOsxxcpyFiIJ33xMdT9j7CFfxCBRa2+x
# q4aLT8LWRV+dIPyhHsXAj6KxfgommfXkaS+YHS312amyHeUbAgMBAAGjggE6MIIB
# NjAPBgNVHRMBAf8EBTADAQH/MB0GA1UdDgQWBBTs1+OC0nFdZEzfLmc/57qYrhwP
# TzAfBgNVHSMEGDAWgBRF66Kv9JLLgjEtUYunpyGd823IDzAOBgNVHQ8BAf8EBAMC
# AYYweQYIKwYBBQUHAQEEbTBrMCQGCCsGAQUFBzABhhhodHRwOi8vb2NzcC5kaWdp
# Y2VydC5jb20wQwYIKwYBBQUHMAKGN2h0dHA6Ly9jYWNlcnRzLmRpZ2ljZXJ0LmNv
# bS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcnQwRQYDVR0fBD4wPDA6oDigNoY0
# aHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0QXNzdXJlZElEUm9vdENB
# LmNybDARBgNVHSAECjAIMAYGBFUdIAAwDQYJKoZIhvcNAQEMBQADggEBAHCgv0Nc
# Vec4X6CjdBs9thbX979XB72arKGHLOyFXqkauyL4hxppVCLtpIh3bb0aFPQTSnov
# Lbc47/T/gLn4offyct4kvFIDyE7QKt76LVbP+fT3rDB6mouyXtTP0UNEm0Mh65Zy
# oUi0mcudT6cGAxN3J0TU53/oWajwvy8LpunyNDzs9wPHh6jSTEAZNUZqaVSwuKFW
# juyk1T3osdz9HNj0d1pcVIxv76FQPfx2CWiEn2/K2yCNNWAcAgPLILCsWKAOQGPF
# mCLBsln1VWvPJ6tsds5vIy30fnFqI2si/xK4VC0nftg62fC2h5b9W9FcrBjDTZ9z
# twGpn1eqXijiuZQwggYaMIIEAqADAgECAhBiHW0MUgGeO5B5FSCJIRwKMA0GCSqG
# SIb3DQEBDAUAMFYxCzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0
# ZWQxLTArBgNVBAMTJFNlY3RpZ28gUHVibGljIENvZGUgU2lnbmluZyBSb290IFI0
# NjAeFw0yMTAzMjIwMDAwMDBaFw0zNjAzMjEyMzU5NTlaMFQxCzAJBgNVBAYTAkdC
# MRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxKzApBgNVBAMTIlNlY3RpZ28gUHVi
# bGljIENvZGUgU2lnbmluZyBDQSBSMzYwggGiMA0GCSqGSIb3DQEBAQUAA4IBjwAw
# ggGKAoIBgQCbK51T+jU/jmAGQ2rAz/V/9shTUxjIztNsfvxYB5UXeWUzCxEeAEZG
# bEN4QMgCsJLZUKhWThj/yPqy0iSZhXkZ6Pg2A2NVDgFigOMYzB2OKhdqfWGVoYW3
# haT29PSTahYkwmMv0b/83nbeECbiMXhSOtbam+/36F09fy1tsB8je/RV0mIk8XL/
# tfCK6cPuYHE215wzrK0h1SWHTxPbPuYkRdkP05ZwmRmTnAO5/arnY83jeNzhP06S
# hdnRqtZlV59+8yv+KIhE5ILMqgOZYAENHNX9SJDm+qxp4VqpB3MV/h53yl41aHU5
# pledi9lCBbH9JeIkNFICiVHNkRmq4TpxtwfvjsUedyz8rNyfQJy/aOs5b4s+ac7I
# H60B+Ja7TVM+EKv1WuTGwcLmoU3FpOFMbmPj8pz44MPZ1f9+YEQIQty/NQd/2yGg
# W+ufflcZ/ZE9o1M7a5Jnqf2i2/uMSWymR8r2oQBMdlyh2n5HirY4jKnFH/9gRvd+
# QOfdRrJZb1sCAwEAAaOCAWQwggFgMB8GA1UdIwQYMBaAFDLrkpr/NZZILyhAQnAg
# NpFcF4XmMB0GA1UdDgQWBBQPKssghyi47G9IritUpimqF6TNDDAOBgNVHQ8BAf8E
# BAMCAYYwEgYDVR0TAQH/BAgwBgEB/wIBADATBgNVHSUEDDAKBggrBgEFBQcDAzAb
# BgNVHSAEFDASMAYGBFUdIAAwCAYGZ4EMAQQBMEsGA1UdHwREMEIwQKA+oDyGOmh0
# dHA6Ly9jcmwuc2VjdGlnby5jb20vU2VjdGlnb1B1YmxpY0NvZGVTaWduaW5nUm9v
# dFI0Ni5jcmwwewYIKwYBBQUHAQEEbzBtMEYGCCsGAQUFBzAChjpodHRwOi8vY3J0
# LnNlY3RpZ28uY29tL1NlY3RpZ29QdWJsaWNDb2RlU2lnbmluZ1Jvb3RSNDYucDdj
# MCMGCCsGAQUFBzABhhdodHRwOi8vb2NzcC5zZWN0aWdvLmNvbTANBgkqhkiG9w0B
# AQwFAAOCAgEABv+C4XdjNm57oRUgmxP/BP6YdURhw1aVcdGRP4Wh60BAscjW4HL9
# hcpkOTz5jUug2oeunbYAowbFC2AKK+cMcXIBD0ZdOaWTsyNyBBsMLHqafvIhrCym
# laS98+QpoBCyKppP0OcxYEdU0hpsaqBBIZOtBajjcw5+w/KeFvPYfLF/ldYpmlG+
# vd0xqlqd099iChnyIMvY5HexjO2AmtsbpVn0OhNcWbWDRF/3sBp6fWXhz7DcML4i
# TAWS+MVXeNLj1lJziVKEoroGs9Mlizg0bUMbOalOhOfCipnx8CaLZeVme5yELg09
# Jlo8BMe80jO37PU8ejfkP9/uPak7VLwELKxAMcJszkyeiaerlphwoKx1uHRzNyE6
# bxuSKcutisqmKL5OTunAvtONEoteSiabkPVSZ2z76mKnzAfZxCl/3dq3dUNw4rg3
# sTCggkHSRqTqlLMS7gjrhTqBmzu1L90Y1KWN/Y5JKdGvspbOrTfOXyXvmPL6E52z
# 1NZJ6ctuMFBQZH3pwWvqURR8AgQdULUvrxjUYbHHj95Ejza63zdrEcxWLDX6xWls
# /GDnVNueKjWUH3fTv1Y8Wdho698YADR7TNx8X8z2Bev6SivBBOHY+uqiirZtg0y9
# ShQoPzmCcn63Syatatvx157YK9hlcPmVoa1oDE5/L9Uo2bC5a4CH2RwwggY+MIIE
# pqADAgECAhAHnODk0RR/hc05c892LTfrMA0GCSqGSIb3DQEBDAUAMFQxCzAJBgNV
# BAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxKzApBgNVBAMTIlNlY3Rp
# Z28gUHVibGljIENvZGUgU2lnbmluZyBDQSBSMzYwHhcNMjYwMjA5MDAwMDAwWhcN
# MjkwNDIxMjM1OTU5WjBVMQswCQYDVQQGEwJVUzEUMBIGA1UECAwLQ29ubmVjdGlj
# dXQxFzAVBgNVBAoMDkphc29uIEFsYmVyaW5vMRcwFQYDVQQDDA5KYXNvbiBBbGJl
# cmlubzCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAPN6aN4B1yYWkI5b
# 5TBj3I0VV/peETrHb6EY4BHGxt8Ap+eT+WpEpJyEtRYPxEmNJL3A38Bkg7mwzPE3
# /1NK570ZBCuBjSAn4mSDIgIuXZnvyBO9W1OQs5d67MlJLUAEufl18tOr3ST1DeO9
# gSjQSAE5Nql0QDxPnm93OZBon+Fz3CmE+z3MwAe2h4KdtRAnCqwM+/V7iBdbw+JO
# xolpx+7RVjGyProTENIG3pe/hKvPb501lf8uBAADLdjZr5ip8vIWbf857Yw1Bu10
# nVI7HW3eE8Cl5//d1ribHlzTzQLfttW+k+DaFsKZBBL56l4YAlIVRsrOiE1kdHYY
# x6IGrEA809R7+TZA9DzGqyFiv9qmJAbL4fDwetDeyIq+Oztz1LvEdy8Rcd0JBY+J
# 4S0eDEFIA3X0N8VcLeAwabKb9AjulKXwUeqCJLvN79CJ90UTZb2+I+tamj0dn+IK
# MEsJ4v4Ggx72sxFr9+6XziodtTg5Luf2xd6+PhhamOxF2px9LObhBLLEMyRsCHZI
# zVZOFKu9BpHQH7ufGB+Sa80Tli0/6LEyn9+bMYWi2ttn6lLOPThXMiQaooRUq6q2
# u3+F4SaPlxVFLI7OJVMhar6nW6joBvELTJPmANSMjDSRFDfHRCdGbZsL/keELJNy
# +jZctF6VvxQEjFM8/bazu6qYhrA7AgMBAAGjggGJMIIBhTAfBgNVHSMEGDAWgBQP
# Kssghyi47G9IritUpimqF6TNDDAdBgNVHQ4EFgQU6YF0o0D5AVhKHbVocr8GaSIB
# ibAwDgYDVR0PAQH/BAQDAgeAMAwGA1UdEwEB/wQCMAAwEwYDVR0lBAwwCgYIKwYB
# BQUHAwMwSgYDVR0gBEMwQTA1BgwrBgEEAbIxAQIBAwIwJTAjBggrBgEFBQcCARYX
# aHR0cHM6Ly9zZWN0aWdvLmNvbS9DUFMwCAYGZ4EMAQQBMEkGA1UdHwRCMEAwPqA8
# oDqGOGh0dHA6Ly9jcmwuc2VjdGlnby5jb20vU2VjdGlnb1B1YmxpY0NvZGVTaWdu
# aW5nQ0FSMzYuY3JsMHkGCCsGAQUFBwEBBG0wazBEBggrBgEFBQcwAoY4aHR0cDov
# L2NydC5zZWN0aWdvLmNvbS9TZWN0aWdvUHVibGljQ29kZVNpZ25pbmdDQVIzNi5j
# cnQwIwYIKwYBBQUHMAGGF2h0dHA6Ly9vY3NwLnNlY3RpZ28uY29tMA0GCSqGSIb3
# DQEBDAUAA4IBgQAEIsm4xnOd/tZMVrKwi3doAXvCwOA/RYQnFJD7R/bSQRu3wXEK
# 4o9SIefye18B/q4fhBkhNAJuEvTQAGfqbbpxow03J5PrDTp1WPCWbXKX8Oz9vGWJ
# FyJxRGftkdzZ57JE00synEMS8XCwLO9P32MyR9Z9URrpiLPJ9rQjfHMb1BUdvaNa
# yomm7aWLAnD+X7jm6o8sNT5An1cwEAob7obWDM6sX93wphwJNBJAstH9Ozs6LwIS
# OX6sKS7CKm9N3Kp8hOUue0ZHAtZdFl6o5u12wy+zzieGEI50fKnN77FfNKFOWKlS
# 6OJwlArcbFegB5K89LcE5iNSmaM3VMB2ADV1FEcjGSHw4lTg1Wx+WMAMdl/7nbvf
# FxJ9uu5tNiT54B0s+lZO/HztwXYQUczdsFon3pjsNrsk9ZlalBi5SHkIu+F6g7tW
# iEv3rtVApmJRnLkUr2Xq2a4nbslUCt4jKs5UX4V1nSX8OM++AXoyVGO+iTj7z+pl
# 6XE9Gw/Td6WKKKswgga0MIIEnKADAgECAhANx6xXBf8hmS5AQyIMOkmGMA0GCSqG
# SIb3DQEBCwUAMGIxCzAJBgNVBAYTAlVTMRUwEwYDVQQKEwxEaWdpQ2VydCBJbmMx
# GTAXBgNVBAsTEHd3dy5kaWdpY2VydC5jb20xITAfBgNVBAMTGERpZ2lDZXJ0IFRy
# dXN0ZWQgUm9vdCBHNDAeFw0yNTA1MDcwMDAwMDBaFw0zODAxMTQyMzU5NTlaMGkx
# CzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdpQ2VydCwgSW5jLjFBMD8GA1UEAxM4
# RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3RhbXBpbmcgUlNBNDA5NiBTSEEyNTYg
# MjAyNSBDQTEwggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC0eDHTCphB
# cr48RsAcrHXbo0ZodLRRF51NrY0NlLWZloMsVO1DahGPNRcybEKq+RuwOnPhof6p
# vF4uGjwjqNjfEvUi6wuim5bap+0lgloM2zX4kftn5B1IpYzTqpyFQ/4Bt0mAxAHe
# HYNnQxqXmRinvuNgxVBdJkf77S2uPoCj7GH8BLuxBG5AvftBdsOECS1UkxBvMgEd
# gkFiDNYiOTx4OtiFcMSkqTtF2hfQz3zQSku2Ws3IfDReb6e3mmdglTcaarps0wjU
# jsZvkgFkriK9tUKJm/s80FiocSk1VYLZlDwFt+cVFBURJg6zMUjZa/zbCclF83bR
# VFLeGkuAhHiGPMvSGmhgaTzVyhYn4p0+8y9oHRaQT/aofEnS5xLrfxnGpTXiUOeS
# LsJygoLPp66bkDX1ZlAeSpQl92QOMeRxykvq6gbylsXQskBBBnGy3tW/AMOMCZIV
# NSaz7BX8VtYGqLt9MmeOreGPRdtBx3yGOP+rx3rKWDEJlIqLXvJWnY0v5ydPpOjL
# 6s36czwzsucuoKs7Yk/ehb//Wx+5kMqIMRvUBDx6z1ev+7psNOdgJMoiwOrUG2Zd
# SoQbU2rMkpLiQ6bGRinZbI4OLu9BMIFm1UUl9VnePs6BaaeEWvjJSjNm2qA+sdFU
# eEY0qVjPKOWug/G6X5uAiynM7Bu2ayBjUwIDAQABo4IBXTCCAVkwEgYDVR0TAQH/
# BAgwBgEB/wIBADAdBgNVHQ4EFgQU729TSunkBnx6yuKQVvYv1Ensy04wHwYDVR0j
# BBgwFoAU7NfjgtJxXWRM3y5nP+e6mK4cD08wDgYDVR0PAQH/BAQDAgGGMBMGA1Ud
# JQQMMAoGCCsGAQUFBwMIMHcGCCsGAQUFBwEBBGswaTAkBggrBgEFBQcwAYYYaHR0
# cDovL29jc3AuZGlnaWNlcnQuY29tMEEGCCsGAQUFBzAChjVodHRwOi8vY2FjZXJ0
# cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVzdGVkUm9vdEc0LmNydDBDBgNVHR8E
# PDA6MDigNqA0hjJodHRwOi8vY3JsMy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVz
# dGVkUm9vdEc0LmNybDAgBgNVHSAEGTAXMAgGBmeBDAEEAjALBglghkgBhv1sBwEw
# DQYJKoZIhvcNAQELBQADggIBABfO+xaAHP4HPRF2cTC9vgvItTSmf83Qh8WIGjB/
# T8ObXAZz8OjuhUxjaaFdleMM0lBryPTQM2qEJPe36zwbSI/mS83afsl3YTj+IQhQ
# E7jU/kXjjytJgnn0hvrV6hqWGd3rLAUt6vJy9lMDPjTLxLgXf9r5nWMQwr8Myb9r
# EVKChHyfpzee5kH0F8HABBgr0UdqirZ7bowe9Vj2AIMD8liyrukZ2iA/wdG2th9y
# 1IsA0QF8dTXqvcnTmpfeQh35k5zOCPmSNq1UH410ANVko43+Cdmu4y81hjajV/gx
# dEkMx1NKU4uHQcKfZxAvBAKqMVuqte69M9J6A47OvgRaPs+2ykgcGV00TYr2Lr3t
# y9qIijanrUR3anzEwlvzZiiyfTPjLbnFRsjsYg39OlV8cipDoq7+qNNjqFzeGxcy
# tL5TTLL4ZaoBdqbhOhZ3ZRDUphPvSRmMThi0vw9vODRzW6AxnJll38F0cuJG7uEB
# YTptMSbhdhGQDpOXgpIUsWTjd6xpR6oaQf/DJbg3s6KCLPAlZ66RzIg9sC+NJpud
# /v4+7RWsWCiKi9EOLLHfMR2ZyJ/+xhCx9yHbxtl5TPau1j/1MIDpMPx0LckTetiS
# uEtQvLsNz3Qbp7wGWqbIiOWCnb5WqxL3/BAPvIXKUjPSxyZsq8WhbaM2tszWkPZP
# ubdcMIIG7TCCBNWgAwIBAgIQCE/cM09+RU7bww+P+ZIYNTANBgkqhkiG9w0BAQsF
# ADBpMQswCQYDVQQGEwJVUzEXMBUGA1UEChMORGlnaUNlcnQsIEluYy4xQTA/BgNV
# BAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQgVGltZVN0YW1waW5nIFJTQTQwOTYgU0hB
# MjU2IDIwMjUgQ0ExMB4XDTI2MDgwNTAwMDAwMFoXDTM3MTEwNDIzNTk1OVowYzEL
# MAkGA1UEBhMCVVMxFzAVBgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMTswOQYDVQQDEzJE
# aWdpQ2VydCBTSEEyNTYgUlNBNDA5NiBUaW1lc3RhbXAgUmVzcG9uZGVyIDIwMjYg
# MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBALZ7pvLJ/s1K+NSbTGWz
# /TjGMPh8CQ6RucZCLv5anHzWJjF/NWJrFIhy24fcpKXlgRiky4WAawDfU3YP0BMx
# t9l3Dm5oCG5Z69AqEN1kgHg2epx+l+lZBcmJCcN0ASURML5uFIS80sZsDwO3BSkU
# xDjLJhBI+qiZP3aixAC/qEGLjsBNlLol9VZ7pfGEXiMlneJIC5/YKuizVzNFKZZE
# eoy/0B8Zm+nzKBgSWG52lCO1w+nCg6XpCtklTJXeIg283hw7TmmsZXR+SMbjbrEO
# vZ3fP2VxIgeR28Y90ZStd3F9VuA5RVynb/whITPAo9b75Zr4Ta6Mj3URm26QZYMn
# /FnbuTegcoRcFEZ9FOqM5T6MTdtr/n74lIT/ug0eeOzmZ6QTFg33otX+bFRsIolv
# ykE1jive4PuESaT8zzVeFWDAMDtozNgLctkGD1ZjkEyZtJrLl5ya0m5doH/ScpaZ
# CZVl6pNUOCybMc/kxC6EAmSJY24L0yYKD1Nkddsnb/ItVKi/2nXpQNMu1PT5prW8
# 3vV8d67WowuUs0HdY4H8AMLGvdL/WHEj3ZnqMqAQQP9u3Ai9t+5eQ02GDwy0ODjd
# zi0xlp70W+ow63/0++YDEX1M0iwgUHwbrJvfpklkZQvw3+kv3vUPItdwroczk9ic
# flf55W1zOEKAcJVAIXpcMCU9AgMBAAGjggGVMIIBkTAMBgNVHRMBAf8EAjAAMB0G
# A1UdDgQWBBQUyWOKMC7USvtulPPm40B+9ezN4jAfBgNVHSMEGDAWgBTvb1NK6eQG
# fHrK4pBW9i/USezLTjAOBgNVHQ8BAf8EBAMCB4AwFgYDVR0lAQH/BAwwCgYIKwYB
# BQUHAwgwgZUGCCsGAQUFBwEBBIGIMIGFMCQGCCsGAQUFBzABhhhodHRwOi8vb2Nz
# cC5kaWdpY2VydC5jb20wXQYIKwYBBQUHMAKGUWh0dHA6Ly9jYWNlcnRzLmRpZ2lj
# ZXJ0LmNvbS9EaWdpQ2VydFRydXN0ZWRHNFRpbWVTdGFtcGluZ1JTQTQwOTZTSEEy
# NTYyMDI1Q0ExLmNydDBfBgNVHR8EWDBWMFSgUqBQhk5odHRwOi8vY3JsMy5kaWdp
# Y2VydC5jb20vRGlnaUNlcnRUcnVzdGVkRzRUaW1lU3RhbXBpbmdSU0E0MDk2U0hB
# MjU2MjAyNUNBMS5jcmwwIAYDVR0gBBkwFzAIBgZngQwBBAIwCwYJYIZIAYb9bAcB
# MA0GCSqGSIb3DQEBCwUAA4ICAQCNxTphHp1SCt+ZrAmAfn0oQLFr0mLywSLaDXQI
# ENoyKqxrFbJblzCVP/pkXmwXOdrOpWygLzlT12os5ipDCy35RBCg2UMeApEtrfGh
# z45F4Wt4WGdNdIbRWt3YTYJmpR+b7lr4d7Uwn+H600u4D7RnOGf8Wj4UNgAdZkfH
# hHv1mx9EVh71SJelcEN/oORSjXzdjfw1iZH9d8Nh/thn6hH23d+VsPAr6GAYyzSA
# 02nXD1nYLI7Ijmiv+xLCiYC41DSFYL3GhTiy0PxpawPtGRyaBVGzq+UiTfM8pD7K
# VyF5aQyWP4KhVGUUTnmm/RlYJoW3TiXA/+t0YcT2oRVBm3JETjajHug2AL+v5jht
# KVnd3D0rbHXEu27o+Q8p4sEWPMqKDB+qbceb6T/6WcwTwXmQ9lOCLLYcsQeSWmvK
# qzpAec9etE14jOQAzLKWdE3w/TCaKtLRaRT7LCkRYVnhA2D73FLje1O5b3HR5eHs
# 0NzU/+xX7NbEdcofy0W3Wdwd1XOqtlpg/JgwtKfZM5dqO94lbUveOiJBI+xZEbGR
# sMNbXmMREUTgu+Oca7Y73MPWcslIx2VhkSKSXjDbD6rgg39H5Mh7QfieAIjWagkJ
# Nt68Yfim6cjEzVSiLSeZfdkr5dtFPTW6jATlWJdYeeDRGCyatf8R1hSjzSvdN8yW
# QPT9gzGCBkQwggZAAgEBMGgwVDELMAkGA1UEBhMCR0IxGDAWBgNVBAoTD1NlY3Rp
# Z28gTGltaXRlZDErMCkGA1UEAxMiU2VjdGlnbyBQdWJsaWMgQ29kZSBTaWduaW5n
# IENBIFIzNgIQB5zg5NEUf4XNOXPPdi036zANBglghkgBZQMEAgEFAKCBhDAYBgor
# BgEEAYI3AgEMMQowCKACgAChAoAAMBkGCSqGSIb3DQEJAzEMBgorBgEEAYI3AgEE
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAx
# a4/ryBGRnXh+Nppu9VNXDy+BqTdtaA08czqR0q08FzANBgkqhkiG9w0BAQEFAASC
# AgAfkcZqroQtnsH6LMR2n1UGVedbCXisf7a5pyDERpR9beBrrLo1MfZtk8lx92kr
# bXqcMWbjOnQskawoYMyBUX0aE+FHXx+1XHes11/iwNcZA+bQa9P/Gkw1GeAlJnUE
# mdc/4RL+dFAhcjRSKcXArzrt0kMryqKisjtbGXEABG5bD1mPfH9b0ILbGENBsNhH
# 3cc+EUSobBvxcnL4m7jDmZrurIIAKd3bARAsLOTHQBCNYKsJ+4eV0FZUw3t+x6kD
# JZXr96HMs6y3C/YAL9TN4nkeYpjVrfjdvUtWJPo7Dg44+hYjUMCPRuPN2RnTZ17S
# VzjYC0pfsL5X6DZSnuvBV5KDmZmvMxSeDCR+r42XSaPJJzH7eD8gCJqBjq/fkDQk
# 31WSXSZKZvPZZKnYriIkUGKFTSRTgDlhPWHfmnP6uyQXyLyLHQGqckOvUmYTWoN7
# BKoUuOxbLeV/+qGiEKq3ZyJ2OgPAgEhSktHLj4wc477aYJB2RcBP7bJEz7KuXErn
# wzQsPAA/dxfS8evPK1UXg2wDdHoxnznkH0EFa7IBn7ZvTT5R6lMzP5tTGfIeJ/3K
# qBnH0KcfozWvQb95Ti8lQow7fsin12M7jn72IXrrLgEQ8WPy3SKUieodvUNHej2R
# wcPi6SeFTBGyjqM0Baeqr8eceq6xuw48VvumjUrrhnhnLaGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjkyMDI0NTFaMC8GCSqGSIb3DQEJBDEiBCD3VZtYJPxK
# teKmxc/5+CieLEd3E6n6MDCPPj8rxuvPVDANBgkqhkiG9w0BAQEFAASCAgB5pprq
# a7JKsoIEEiuPuIudAb0yQH1DBuLJvnGy1+uf8Gg6YuR0XR0rxO54QV+3pNfal3kn
# h/E/mansjAfGJAKfaqflXXztjr/IoaLiDgDx/RGNXaZ4d1Y/o0WzJZM8f186wAr4
# Y28Jrg2yvypAzCtqSLnKuhrsie5RrHIZbUnJS5HsQEOjc+ehM7cN5Q17I2Wr8zL/
# WrvE0n3TvnwpcSce/Vhpokk8HkpMJzuyKkXcaPgQvSGhi11EG0NXuojJ3idTFGid
# NxwHYQexp0wf+qI2o86gW6os5i+iyQO9W73mbvAnWIdV1PgKlV9IncN5uKsZvu9f
# u90mj9zQvQCALlLYuchaGSM770y7ptUlBpgYgQruzvSZNgOFFUmNGXiq5YGlsxsb
# 0xTEfLWnh9oH2mExAsX7iMcpjOrePzPKUYHw++WSEkyzZzbL/CxigjUMRgWyuTrZ
# ZaAMQewdKvyKLVNwMRB0khmBkBoyBDbjrwxHWG7sgfeQqhHi9+6jj+8sckIi2wpS
# kzZjN108c2nyJx+54CMXRcQv1WDs6bA0J13JKzFBVvORSZWBKsDik8Xcc0Yys/2c
# +gP8bF6RkU6Q8B/dYTgJnsMuVTC82kR90nxgu/XOzpRczGtYwl5/uW2RaBQFXuJY
# fgUJefD4oo7cArpbUh8+j/hbYlcnmCFpAizTVQ==
# SIG # End signature block
