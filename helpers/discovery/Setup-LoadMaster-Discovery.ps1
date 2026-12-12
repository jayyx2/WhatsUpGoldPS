<#
.SYNOPSIS
    Kemp LoadMaster Discovery - Discover appliance, virtual services,
    sub-VS, and real servers, then optionally push to WhatsUp Gold.

.DESCRIPTION
    Interactive script that discovers LoadMaster infrastructure via the
    RESTful APIv2, then lets you choose what to do with the results:

      [1] Push monitors to WhatsUp Gold (requires an explicit action)
      [2] Export discovery plan to JSON
      [3] Export discovery plan to CSV
      [4] Show full plan table in console
      [5] Generate HTML dashboard (live metrics)
      [6] Exit
      [7] Dashboard + Push to WUG (requires an explicit action)

    Architecture (when pushed to WUG):
      [LoadMaster Device]
          |-- "LM Health [hostname]"             (Active Monitor)
          |-- "LM CPU % [hostname]"              (Perf Monitor)
          |-- "LM Active Conns [hostname]"       (Perf Monitor)
          |-- "LM TPS [hostname]"                (Perf Monitor)
      [VS Device: WebApp]
          |-- "LM VS Health [WebApp]"            (Active Monitor)
          |-- "LM VS Active Conns [WebApp]"      (Perf Monitor)
          |-- "LM VS Conns/sec [WebApp]"         (Perf Monitor)
      [RS Device: 10.0.0.10:8080]
          |-- "LM RS Active Conns [10.0.0.10:8080 on WebApp]"  (Perf Monitor)
          |-- "LM RS Connections [10.0.0.10:8080 on WebApp]"   (Perf Monitor)

    Authentication:
      - API Key for standalone discovery
      - Basic Auth (bal:password) for standalone discovery

    WUG pushes require password authentication and explicitly selected WUG
    REST credential IDs. API-key URLs must not be stored in monitor definitions.

    First Run:
      1. Prompts for LoadMaster host, port, auth method
      2. Stores credentials in DPAPI vault
      3. Discovers appliance + VS + RS hierarchy
      4. Shows summary, then asks what to do

    Subsequent Runs:
      Loads credentials from vault automatically.

.PARAMETER Target
    LoadMaster host(s) - IP address or FQDN. Accepts multiple values. Each host
    uses its own vault entry; the dashboard displays only the first host.

.PARAMETER ApiPort
    LoadMaster API port. Default: 443.

.PARAMETER AuthMethod
    Authentication method: 'ApiKey' (default) or 'Password'.

.PARAMETER Action
    What to do with results. When specified, skips the interactive menu.
    Valid: PushToWUG, ExportJSON, ExportCSV, ShowTable, Dashboard, DashboardAndPush,
    PlanWUGDevices, MatchWUGDevices, ReconcileHealth, None.
    PushToWUG and DashboardAndPush require Password authentication and WUG REST credential IDs.
    PlanWUGDevices returns proposed separate-device identities without contacting WUG.
    MatchWUGDevices compares those identities to accessible WUG devices without changes.

.PARAMETER WUGRestCredentialId
    For PushToWUG, DashboardAndPush, or ReconcileHealth, the existing WUG REST credential IDs in target order.
    Reconciliation updates only explicitly managed assignments; it does not provision them.

.PARAMETER PlanOutputPath
    Export the discovery plan as secret-redacted CLIXML for the runner.
.PARAMETER SkipDashboardDeployment
    Generate dashboards without copying them to a local WUG installation.
.PARAMETER RequireCompletePush
    Require an explicit action and complete, credential-backed push.
.PARAMETER WUGServer
    WhatsUp Gold server address. Default: 192.168.74.74.

.PARAMETER WUGCredential
    PSCredential for WhatsUp Gold admin login.

.PARAMETER OutputPath
    Directory for export files and dashboards.

.PARAMETER NonInteractive
    Suppress all prompts. Uses cached vault credentials.

.EXAMPLE
    .\Setup-LoadMaster-Discovery.ps1
    # Interactive mode.

.EXAMPLE
    .\Setup-LoadMaster-Discovery.ps1 -Target 10.0.0.5 -AuthMethod Password -Action PushToWUG -WUGRestCredentialId 101 -NonInteractive

.EXAMPLE
    .\Setup-LoadMaster-Discovery.ps1 -Target 10.0.0.5 -AuthMethod Password -Action Dashboard

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Requires: LoadMaster firmware 7.2.50+ for APIv2 JSON support.
    Encoding: UTF-8 with BOM
#>
[CmdletBinding()]
param(
    [string[]]$Target,

    [int]$ApiPort = 443,

    [ValidateSet('ApiKey', 'Password')]
    [string]$AuthMethod = 'ApiKey',

    [ValidateSet('PushToWUG', 'ExportJSON', 'ExportCSV', 'ShowTable', 'Dashboard', 'DashboardAndPush', 'PlanWUGDevices', 'MatchWUGDevices', 'ReconcileHealth', 'None')]
    [string]$Action,

    [int[]]$WUGRestCredentialId,

    [string]$WUGServer = '192.168.74.74',

    [PSCredential]$WUGCredential,

    [string]$OutputPath,

    [string]$PlanOutputPath,

    [switch]$SkipDashboardDeployment,

    [switch]$RequireCompletePush,

    [switch]$NonInteractive
)

if ($RequireCompletePush -and -not $Action) {
    throw 'LoadMaster strict runner push requires an explicit action and WUG REST credential IDs. WUG was not changed.'
}
if ($Action -eq 'MatchWUGDevices' -and $WUGCredential) {
    throw 'MatchWUGDevices requires WUG credentials from the selected discovery vault.'
}
if ($Action -in @('ReconcileHealth', 'PushToWUG', 'DashboardAndPush')) {
    if (-not $PSBoundParameters.ContainsKey('AuthMethod') -or $AuthMethod -ne 'Password' -or
        -not $Target -or -not $WUGRestCredentialId -or $Target.Count -ne @($WUGRestCredentialId).Count -or
        $ApiPort -lt 1 -or $ApiPort -gt 65535 -or $WUGCredential) {
        throw 'LoadMaster WUG operations require explicit targets, Password authentication, a valid API port, and one WUG REST credential ID per target. WUG credentials must come from the discovery vault.'
    }
    $seenTargets = @{}
    for ($i = 0; $i -lt $Target.Count; $i++) {
        if ($Target[$i] -notmatch '^[A-Za-z0-9._:-]+$' -or $seenTargets.ContainsKey($Target[$i]) -or $WUGRestCredentialId[$i] -le 0) {
            throw 'LoadMaster WUG operations require unique, valid targets and positive WUG REST credential IDs.'
        }
        $seenTargets[$Target[$i]] = $true
    }
}

# --- Output directory ---------------------------------------------------------
if (-not $OutputPath) {
    if ($NonInteractive) {
        $OutputPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output'
    } else {
        $OutputPath = $env:TEMP
    }
}
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
$OutputDir = $OutputPath

# --- Load helpers -------------------------------------------------------------
$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
. (Join-Path $scriptDir 'DiscoveryHelpers.ps1')
. (Join-Path $scriptDir 'DiscoveryProvider-LoadMaster.ps1')

# Load dynamic dashboard generator
$dynDashPath = Join-Path (Split-Path $scriptDir -Parent) 'reports\Export-DynamicDashboardHtml.ps1'
if (Test-Path $dynDashPath) { . $dynDashPath }

# ==============================================================================
# STEP 1: Gather target info
# ==============================================================================
Write-Host "=== Kemp LoadMaster Discovery ===" -ForegroundColor Cyan
Write-Host ""

# --- Resolve LoadMaster host(s) -----------------------------------------------
$DefaultHost = '10.0.0.1'
if ($Target) {
    $LMHosts = @($Target)
}
elseif ($NonInteractive) {
    Write-Error 'No -Target specified for non-interactive mode. Exiting.'
    return
}
else {
    Write-Host "Enter LoadMaster host(s) - IP address or FQDN." -ForegroundColor Cyan
    Write-Host "For multiple hosts, separate with commas." -ForegroundColor Gray
    $hostInput = Read-Host -Prompt "LoadMaster host(s)"
    if ([string]::IsNullOrWhiteSpace($hostInput)) {
        Write-Error 'No host provided. Exiting.'
        return
    }
    $LMHosts = @($hostInput -split '\s*,\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
if ($LMHosts.Count -eq 0) {
    Write-Error 'No valid host provided. Exiting.'
    return
}
Write-Host "Targets: $($LMHosts -join ', ')" -ForegroundColor Cyan
Write-Host ""

# --- Resolve port --------------------------------------------------------------
if (-not $PSBoundParameters.ContainsKey('ApiPort') -and -not $NonInteractive) {
    $portInput = Read-Host -Prompt "LoadMaster API port [default: $ApiPort]"
    if ($portInput -and $portInput -match '^\d+$') {
        $ApiPort = [int]$portInput
    }
}

# ==============================================================================
# STEP 2: Authentication (API Key OR bal:password)
# ==============================================================================
$credentialsByHost = @{}

$authChoice = if ($AuthMethod -eq 'Password') { '2' } else { '1' }
if (-not $PSBoundParameters.ContainsKey('AuthMethod') -and -not $NonInteractive) {
    Write-Host ""
    Write-Host "Authentication method:" -ForegroundColor Cyan
    Write-Host "  [1] API Key (standalone discovery)" -ForegroundColor White
    Write-Host "  [2] bal:password (standalone discovery)" -ForegroundColor White
    Write-Host ""
    $authChoice = Read-Host -Prompt "Choice [1/2, default: 1]"
}

foreach ($lmTarget in $LMHosts) {
    if ($authChoice -eq '2') {
        $credSplat = @{ Name = "LoadMaster.$lmTarget.Credential"; CredType = 'PSCredential'; ProviderLabel = 'LoadMaster' }
    }
    else {
        $credSplat = @{ Name = "LoadMaster.$lmTarget.ApiKey"; CredType = 'BearerToken'; ProviderLabel = 'LoadMaster' }
    }
    if ($NonInteractive) { $credSplat.NonInteractive = $true }
    elseif ($Action) { $credSplat.AutoUse = $true }
    $resolvedCredential = Resolve-DiscoveryCredential @credSplat
    if (-not $resolvedCredential) {
        throw "No LoadMaster credential available for $lmTarget. Discovery was not started."
    }
    $credentialsByHost[$lmTarget] = $resolvedCredential
}

$LMApiKey = if ($authChoice -ne '2') { $credentialsByHost[$LMHosts[0]] } else { $null }
$LMCredential = if ($authChoice -eq '2') { $credentialsByHost[$LMHosts[0]] } else { $null }

# ==============================================================================
# STEP 3: Discover - query LoadMaster API
# ==============================================================================
Write-Host ""
Write-Host "Querying LoadMaster at $($LMHosts -join ', ')..." -ForegroundColor Cyan

$allPlan = @()
foreach ($lmHost in $LMHosts) {
    $hostCredential = $credentialsByHost[$lmHost]
    $discoveryCred = if ($authChoice -eq '2') {
        @{ UserName = $hostCredential.UserName; Password = $hostCredential.Password }
    }
    else {
        @{ ApiKey = $hostCredential }
    }
    $hostPlan = @(Invoke-Discovery -ProviderName 'LoadMaster' `
        -Target @($lmHost) `
        -ApiPort $ApiPort `
        -Credential $discoveryCred)

    if ($hostPlan.Count -eq 0) {
        throw "No items discovered for ${lmHost}. The LoadMaster plan was not exported."
    }
    if ($Action -in @('ReconcileHealth', 'PlanWUGDevices', 'MatchWUGDevices', 'PushToWUG', 'DashboardAndPush')) {
        $appliances = @($hostPlan | Where-Object {
            $_.ProviderName -eq 'LoadMaster' -and $_.UniqueKey -ieq "LM:${lmHost}:${ApiPort}:active:health"
        })
        if ($appliances.Count -ne 1) {
            throw "The LoadMaster appliance inventory for ${lmHost} is missing or ambiguous. WUG was not changed."
        }
        if ($Action -in @('PlanWUGDevices', 'MatchWUGDevices', 'PushToWUG', 'DashboardAndPush') -and
            ($appliances[0].HealthInventoryIssueCount -isnot [int] -or $appliances[0].HealthInventoryIssueCount -ne 0 -or
                $appliances[0].HealthInventoryIssues -cne '[]')) {
            throw "The LoadMaster inventory for ${lmHost} has reported issues; a WUG device plan cannot be produced."
        }
    }
    $allPlan += $hostPlan
}
$plan = $allPlan

if ($Action -in @('ReconcileHealth', 'MatchWUGDevices', 'PushToWUG', 'DashboardAndPush')) {
    $wugConnection = Resolve-DiscoveryCredential -Name 'WUG.Server' -CredType WUGServer -NonInteractive
    if (-not $wugConnection -or -not $wugConnection.Server -or -not $wugConnection.Credential) {
        throw 'A WUG.Server connection is required in the selected discovery vault.'
    }
    if ($PSBoundParameters.ContainsKey('WUGServer') -and $WUGServer -ine $wugConnection.Server) {
        throw 'The selected vault WUG.Server does not match -WUGServer. WUG was not changed.'
    }
    $repoRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
    $repoPsd1 = Join-Path $repoRoot 'WhatsUpGoldPS.psd1'
    if (Test-Path $repoPsd1) { Import-Module $repoPsd1 -Force -ErrorAction Stop }
    else { Import-Module WhatsUpGoldPS -ErrorAction Stop }
    Connect-WUGServer -serverUri $wugConnection.Server -Port $wugConnection.Port `
        -Protocol $wugConnection.Protocol -Credential $wugConnection.Credential `
        -IgnoreSSLErrors:$wugConnection.IgnoreSSL -DoNotSave -ErrorAction Stop
    if ($Action -in @('ReconcileHealth', 'PushToWUG', 'DashboardAndPush')) {
        $credentialIds = @{}
        for ($i = 0; $i -lt $LMHosts.Count; $i++) {
            $credentialIds["LM:$($LMHosts[$i]):${ApiPort}"] = $WUGRestCredentialId[$i]
        }
        if ($Action -eq 'ReconcileHealth') {
            Sync-LoadMasterHealthAssignments -Plan @($plan) -CredentialIdByScope $credentialIds -ErrorAction Stop
        }
        else {
            if ($PlanOutputPath) { Export-DiscoveryRunnerPlan -Plan @($plan) -Path $PlanOutputPath -ErrorAction Stop }
            $refreshPlan = {
                foreach ($targetHost in $LMHosts) {
                    $cred = $credentialsByHost[$targetHost]
                    Invoke-Discovery -ProviderName 'LoadMaster' -Target @($targetHost) -ApiPort $ApiPort `
                        -Credential @{ UserName = $cred.UserName; Password = $cred.Password }
                }
            }
            $provision = Invoke-LoadMasterWUGProvision -Plan @($plan) -CredentialIdByScope $credentialIds `
                -RefreshPlan $refreshPlan -Confirm:$false -ErrorAction Stop
            try {
                $freshPlan = @(& $refreshPlan)
                Assert-LoadMasterProvisionPlanUnchanged -OriginalPlan @($plan) -FreshPlan $freshPlan -CredentialIdByScope $credentialIds
                $reconciled = Sync-LoadMasterHealthAssignments -Plan $freshPlan -CredentialIdByScope $credentialIds -Confirm:$false -ErrorAction Stop
            }
            catch { throw "LoadMaster provisioning completed, but health reconciliation failed; assignments may remain disabled or partially updated. $($_.Exception.Message)" }
            $provision
            $reconciled
        }
    }
    else {
        $devicePlan = @(Get-LoadMasterDevicePlan -Plan @($plan))
        Get-LoadMasterWUGDeviceMatches -DevicePlan $devicePlan -ErrorAction Stop
    }
    if ($Action -ne 'DashboardAndPush') { return }
    $Action = 'Dashboard'
}

$duplicateNames = @($plan | Group-Object -Property ItemType, Name | Where-Object { $_.Count -gt 1 })
if ($duplicateNames.Count) {
    throw "LoadMaster discovery produced duplicate monitor names. The plan was not exported: $($duplicateNames.Name -join ', ')."
}

if ($Action -eq 'PlanWUGDevices') {
    Get-LoadMasterDevicePlan -Plan @($plan) | Select-Object Identity, DeviceType, Address, WUGName, OwnershipMarker,
        @{ Name = 'MonitorCount'; Expression = { $_.Items.Count } }
    return
}

if ($PlanOutputPath) {
    Export-DiscoveryRunnerPlan -Plan @($plan) -Path $PlanOutputPath -ErrorAction Stop
}

if (-not $plan -or $plan.Count -eq 0) {
    Write-Warning "No items discovered. Check LoadMaster connectivity and credentials."
    return
}

# ==============================================================================
# STEP 4: Show the plan
# ==============================================================================

# Group items by device
$devicePlan = [ordered]@{}

foreach ($item in $plan) {
    $type = $item.Attributes['LoadMaster.DeviceType']
    switch ($type) {
        'Appliance' {
            $key  = "appliance:$($item.Attributes['LoadMaster.ApiHost'])"
            $name = $item.Attributes['LoadMaster.Hostname']
            $ip   = $item.Attributes['LoadMaster.ApiHost']
        }
        'VirtualService' {
            $vsIdx = $item.Attributes['LoadMaster.VSIndex']
            $key   = "vs:$($item.Attributes['LoadMaster.ApiHost']):${vsIdx}"
            $name  = if ($item.Attributes['LoadMaster.VSNickName']) {
                $item.Attributes['LoadMaster.VSNickName']
            } else {
                "$($item.Attributes['LoadMaster.VSAddress']):$($item.Attributes['LoadMaster.VSPort'])"
            }
            $ip = $item.Attributes['LoadMaster.VSAddress']
        }
        'SubVirtualService' {
            $subIdx = $item.Attributes['LoadMaster.VSIndex']
            $key    = "subvs:$($item.Attributes['LoadMaster.ApiHost']):${subIdx}"
            $name   = "SubVS-${subIdx}"
            $ip     = $item.Attributes['LoadMaster.ApiHost']
        }
        'RealServer' {
            $rsAddr = $item.Attributes['LoadMaster.RSAddress']
            $rsPort = $item.Attributes['LoadMaster.RSPort']
            $rsIdx  = $item.Attributes['LoadMaster.RSIndex']
            $parentVS = $item.Attributes['LoadMaster.ParentVSIndex']
            $key  = "rs:$($item.Attributes['LoadMaster.ApiHost']):vs${parentVS}:${rsIdx}"
            $name = "${rsAddr}:${rsPort}"
            $ip   = $rsAddr
        }
        default { continue }
    }
    if (-not $devicePlan.Contains($key)) {
        $devicePlan[$key] = @{
            Name  = $name
            IP    = $ip
            Type  = $type
            Attrs = $item.Attributes
            Items = [System.Collections.ArrayList]@()
        }
    }
    [void]$devicePlan[$key].Items.Add($item)
}

$appDevices  = @($devicePlan.Values | Where-Object { $_.Type -eq 'Appliance' })
$vsDevices   = @($devicePlan.Values | Where-Object { $_.Type -eq 'VirtualService' })
$subVSDevs   = @($devicePlan.Values | Where-Object { $_.Type -eq 'SubVirtualService' })
$rsDevices   = @($devicePlan.Values | Where-Object { $_.Type -eq 'RealServer' })

$activeTemplates = @($plan | Where-Object { $_.ItemType -eq 'ActiveMonitor' } | Select-Object -ExpandProperty Name -Unique)
$perfTemplates   = @($plan | Where-Object { $_.ItemType -eq 'PerformanceMonitor' } | Select-Object -ExpandProperty Name -Unique)

Write-Host ""
Write-Host "Discovery complete!" -ForegroundColor Green
Write-Host "  Appliances:             $($appDevices.Count)" -ForegroundColor White
Write-Host "  Virtual Services:       $($vsDevices.Count)" -ForegroundColor White
Write-Host "  Sub-Virtual Services:   $($subVSDevs.Count)" -ForegroundColor White
Write-Host "  Real Servers:           $($rsDevices.Count)" -ForegroundColor White
Write-Host "  Total WUG devices:      $($devicePlan.Count)" -ForegroundColor White
Write-Host ""
Write-Host "  Active monitor templates:  $($activeTemplates.Count)  ($(@($plan | Where-Object { $_.ItemType -eq 'ActiveMonitor' }).Count) assignments)" -ForegroundColor White
Write-Host "  Perf monitor templates:    $($perfTemplates.Count)  ($(@($plan | Where-Object { $_.ItemType -eq 'PerformanceMonitor' }).Count) assignments)" -ForegroundColor White
Write-Host "  Total plan items:          $($plan.Count)" -ForegroundColor White
Write-Host ""

# Per-device summary
$devicePlan.Values | Sort-Object @{E={$_.Type}}, @{E={$_.Name}} |
    ForEach-Object { [PSCustomObject]@{
        Device   = $_.Name
        Type     = $_.Type
        IP       = if ($_.IP) { $_.IP } else { '0.0.0.0' }
        Monitors = $_.Items.Count
    }} |
    Format-Table -AutoSize

# ==============================================================================
# STEP 5: Export or push to WUG
# ==============================================================================

$choice = $null
if ($Action) {
    switch ($Action) {
        'PushToWUG'      { $choice = '1' }
        'ExportJSON'     { $choice = '2' }
        'ExportCSV'      { $choice = '3' }
        'ShowTable'      { $choice = '4' }
        'Dashboard'      { $choice = '5' }
        'None'           { $choice = '6' }
        'DashboardAndPush' { $choice = '7' }
    }
}

if (-not $choice -and $NonInteractive) { $choice = '5' }

if (-not $choice) {
    Write-Host "What would you like to do?" -ForegroundColor Cyan
    Write-Host "  [1] Push monitors to WhatsUp Gold (unavailable)"
    Write-Host "  [2] Export plan to JSON file"
    Write-Host "  [3] Export plan to CSV file"
    Write-Host "  [4] Show full plan table"
    Write-Host "  [5] Generate HTML dashboard (live metrics)"
    Write-Host "  [6] Exit (do nothing)"
    Write-Host "  [7] Dashboard + Push to WUG (unavailable)"
    Write-Host ""
    $choice = Read-Host -Prompt "Choice [1-7]"
}

if ($choice -in @('1', '7')) {
    throw 'LoadMaster WUG push is unavailable from the interactive menu. Use an explicit action with password authentication and WUG REST credential IDs. WUG was not changed.'
}

# Handle DashboardAndPush
if ($choice -eq '7') {
    $actionsToRun = @('5', '1')
} else {
    $actionsToRun = @($choice)
}

foreach ($currentChoice in $actionsToRun) {
switch ($currentChoice) {
    '1' {
        # ==================================================================
        # PushToWUG
        # ==================================================================
        Write-Host "Loading WhatsUpGoldPS module..." -ForegroundColor Cyan
        try {
            $repoRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
            $repoPsd1 = Join-Path $repoRoot 'WhatsUpGoldPS.psd1'
            if (Test-Path $repoPsd1) {
                Import-Module $repoPsd1 -Force -ErrorAction Stop
            } else {
                Import-Module WhatsUpGoldPS -ErrorAction Stop
            }
        }
        catch {
            Write-Error "Could not load WhatsUpGoldPS module: $_"
            return
        }
        $apiResponsePath = Join-Path $PSScriptRoot '..\..\functions\Get-WUGAPIResponse.ps1'
        if (Test-Path $apiResponsePath) { . $apiResponsePath }

        if ($WUGCredential) {
            Connect-WUGServer -serverUri $WUGServer -Credential $WUGCredential -IgnoreSSLErrors
        } else {
            Connect-WUGServer -AutoConnect -IgnoreSSLErrors
        }

        $stats = @{
            HealthCreated = 0; HealthSkipped = 0; HealthFailed = 0
            PerfCreated   = 0; PerfSkipped   = 0; PerfFailed   = 0
            DevicesCreated = 0; DevicesFound = 0
            CredsAssigned = 0
        }
        $wugDeviceMap = @{}

        # ---- 1. Create/find REST API credential ----------------------------
        Write-Host ""
        Write-Host "Setting up LoadMaster REST API credential in WUG..." -ForegroundColor Cyan

        $credName = "LoadMaster REST API - $($LMHosts[0])"
        $lmCredId = $null

        # Search for existing
        try {
            $existingCreds = @(Get-WUGCredential -Type restapi -SearchValue $credName -View basic)
            if ($existingCreds.Count -eq 0) {
                $existingCreds = @(Get-WUGCredential -SearchValue $credName -View basic)
            }
            if ($existingCreds.Count -gt 0) {
                $matchCred = $existingCreds | Where-Object { $_.name -eq $credName } | Select-Object -First 1
                if ($matchCred) {
                    $lmCredId = $matchCred.id
                    Write-Host "  Found existing credential '$credName' (ID: $lmCredId)" -ForegroundColor Green
                }
            }
        }
        catch { Write-Verbose "Credential search error: $_" }

        if (-not $lmCredId) {
            Write-Host "  Creating credential '$credName'..." -ForegroundColor Yellow
            try {
                if ($LMApiKey) {
                    # API Key mode: store key as password, username is a placeholder
                    $credResult = Add-WUGCredential -Name $credName `
                        -Description "LoadMaster API Key (auto-created by discovery)" `
                        -Type restapi `
                        -RestApiUsername 'apikey' `
                        -RestApiPassword $LMApiKey `
                        -RestApiAuthType '0' `
                        -RestApiIgnoreCertErrors 'True'
                }
                else {
                    # Basic Auth mode: bal:password
                    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($LMCredential.Password)
                    $plainPw = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
                    $credResult = Add-WUGCredential -Name $credName `
                        -Description "LoadMaster Basic Auth (auto-created by discovery)" `
                        -Type restapi `
                        -RestApiUsername $LMCredential.UserName `
                        -RestApiPassword $plainPw `
                        -RestApiAuthType '0' `
                        -RestApiIgnoreCertErrors 'True'
                }
                if ($credResult) {
                    if ($credResult.PSObject.Properties['data']) {
                        $lmCredId = $credResult.data.idMap.resultId
                    } elseif ($credResult.PSObject.Properties['resourceId']) {
                        $lmCredId = $credResult.resourceId
                    } elseif ($credResult.PSObject.Properties['id']) {
                        $lmCredId = $credResult.id
                    }
                    if ($lmCredId) {
                        Write-Host "  Created credential (ID: $lmCredId)" -ForegroundColor Green
                    }
                }
            }
            catch {
                Write-Verbose "Standard credential creation failed: $_"
            }

            # Fallback: PATCH template
            if (-not $lmCredId) {
                try {
                    $credUsername = if ($LMApiKey) { 'apikey' } else { $LMCredential.UserName }
                    $credPassword = if ($LMApiKey) { $LMApiKey } else {
                        $b = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($LMCredential.Password)
                        $p = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($b)
                        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($b)
                        $p
                    }
                    $credTpl = @{
                        templateId   = 'lm_restapi_1'
                        name         = $credName
                        description  = 'LoadMaster REST API (auto-created by discovery)'
                        type         = 'restapi'
                        propertyBags = @(
                            @{ name = 'CredRestAPI:Username'; value = $credUsername }
                            @{ name = 'CredRestAPI:Password'; value = $credPassword }
                            @{ name = 'CredRestAPI:Authtype'; value = '0' }
                            @{ name = 'CredRestAPI:IgnoreCertificateErrorsForOAuth2Token'; value = 'True' }
                        )
                    }
                    $credBody = @{ credentials = @($credTpl) } | ConvertTo-Json -Depth 5
                    $credUri  = "${global:WhatsUpServerBaseURI}/api/v1/credentials/-/config/template"
                    $tplResult = Get-WUGAPIResponse -Uri $credUri -Method 'PATCH' -Body $credBody
                    if ($tplResult.data -and $tplResult.data.idMap) {
                        $lmCredId = ($tplResult.data.idMap | Select-Object -First 1).resultId
                        Write-Host "  Created credential via template (ID: $lmCredId)" -ForegroundColor Green
                    }
                }
                catch { Write-Verbose "Template credential creation also failed: $_" }
            }

            # Re-search fallback
            if (-not $lmCredId) {
                try {
                    $recheck = @(Get-WUGCredential -SearchValue $credName -View basic)
                    $match = $recheck | Where-Object { $_.name -eq $credName } | Select-Object -First 1
                    if ($match) {
                        $lmCredId = $match.id
                        Write-Host "  Found credential '$credName' after creation (ID: $lmCredId)" -ForegroundColor Green
                    }
                }
                catch {
                    Write-Warning "  Credential re-check failed for '$credName': $($_.Exception.Message)"
                }
            }

            if (-not $lmCredId) {
                Write-Warning "Could not create REST API credential. Create it manually in WUG."
            }
        }

        # ---- 2a. Create active monitors in library (bulk) ------------------
        Write-Host ""
        Write-Host "Creating active monitor templates in WUG library..." -ForegroundColor Cyan

        $uniqueActiveMonitors = @{}
        foreach ($item in $plan) {
            if ($item.ItemType -eq 'ActiveMonitor' -and -not $uniqueActiveMonitors.ContainsKey($item.Name)) {
                $uniqueActiveMonitors[$item.Name] = $item
            }
        }

        # Check existing active monitors
        $existingActiveNames = @{}
        try {
            foreach ($actName in $uniqueActiveMonitors.Keys) {
                $searchUri = "$($global:WhatsUpServerBaseURI)/api/v1/monitors/-?type=active&view=basic&search=$([uri]::EscapeDataString($actName))"
                $searchResult = Get-WUGAPIResponse -Uri $searchUri -Method GET -ErrorAction SilentlyContinue
                if ($searchResult.data.activeMonitors) {
                    $exact = $searchResult.data.activeMonitors | Where-Object { $_.name -eq $actName } | Select-Object -First 1
                    if ($exact) {
                        $existingActiveNames[$actName] = [int]$exact.id
                        $stats.HealthSkipped++
                    }
                }
            }
        }
        catch { Write-Verbose "Active monitor search error: $_" }

        $toCreateActive = @($uniqueActiveMonitors.Keys | Where-Object { -not $existingActiveNames.ContainsKey($_) })
        Write-Host "  Existing: $($existingActiveNames.Count) | New: $($toCreateActive.Count)" -ForegroundColor DarkGray

        if ($toCreateActive.Count -gt 0) {
            $activeTemplateArr = @()
            $actTplIdMap = @{}
            $actTplIdx = 0
            foreach ($actName in $toCreateActive) {
                $actItem = $uniqueActiveMonitors[$actName]
                $mp = $actItem.MonitorParams
                $tplId = "act_$actTplIdx"
                $actTplIdMap[$tplId] = $actName
                $actTplIdx++

                $bags = @(
                    @{ name = 'MonRestApi:RestUrl';                value = "$($mp.RestApiUrl)" }
                    @{ name = 'MonRestApi:HttpMethod';             value = if ($mp.RestApiMethod) { "$($mp.RestApiMethod)" } else { 'GET' } }
                    @{ name = 'MonRestApi:HttpTimeoutMs';          value = if ($mp.RestApiTimeoutMs) { "$($mp.RestApiTimeoutMs)" } else { '10000' } }
                    @{ name = 'MonRestApi:IgnoreCertErrors';       value = if ($mp.RestApiIgnoreCertErrors) { "$($mp.RestApiIgnoreCertErrors)" } else { '1' } }
                    @{ name = 'MonRestApi:UseAnonymousAccess';     value = if ($mp.RestApiUseAnonymous) { "$($mp.RestApiUseAnonymous)" } else { '1' } }
                    @{ name = 'MonRestApi:CustomHeader';           value = if ($mp.RestApiCustomHeader) { "$($mp.RestApiCustomHeader)" } else { '' } }
                    @{ name = 'MonRestApi:DownIfResponseCodeIsIn'; value = if ($mp.RestApiDownIfResponseCodeIsIn) { "$($mp.RestApiDownIfResponseCodeIsIn)" } else { '[]' } }
                    @{ name = 'MonRestApi:ComparisonList';         value = if ($mp.RestApiComparisonList) { "$($mp.RestApiComparisonList)" } else { '[]' } }
                    @{ name = 'Cred:Type';                        value = '8192' }
                )

                $activeTemplateArr += @{
                    templateId      = $tplId
                    name            = $actName
                    description     = 'LoadMaster REST API active monitor (auto-created by discovery)'
                    useInDiscovery  = $false
                    monitorTypeInfo = @{
                        baseType = 'active'
                        classId  = 'f0610672-d515-4268-bd21-ac5ebb1476ff'
                    }
                    propertyBags    = $bags
                }
            }

            try {
                $batchSize = 50
                for ($bi = 0; $bi -lt $activeTemplateArr.Count; $bi += $batchSize) {
                    $batchEnd = [Math]::Min($bi + $batchSize - 1, $activeTemplateArr.Count - 1)
                    $actBatch = @($activeTemplateArr[$bi..$batchEnd])
                    if ($activeTemplateArr.Count -gt $batchSize) {
                        $batchNum = [Math]::Floor($bi / $batchSize) + 1
                        $totalBatches = [Math]::Ceiling($activeTemplateArr.Count / $batchSize)
                        Write-Host "      Batch $batchNum/$totalBatches ($($actBatch.Count) monitors)..." -ForegroundColor DarkGray
                    }

                    $bulkActResult = Add-WUGMonitorTemplate -ActiveMonitors $actBatch
                    if ($bulkActResult.idMap) {
                        foreach ($mapping in $bulkActResult.idMap) {
                            $tplId = $mapping.templateId
                            $resultId = $mapping.resultId
                            if ($actTplIdMap.ContainsKey($tplId) -and $resultId) {
                                $actName = $actTplIdMap[$tplId]
                                $existingActiveNames[$actName] = [int]$resultId
                                $stats.HealthCreated++
                            }
                        }
                    }
                    if ($bulkActResult.errors) {
                        foreach ($err in $bulkActResult.errors) {
                            $errName = if ($actTplIdMap.ContainsKey($err.templateId)) { $actTplIdMap[$err.templateId] } else { $err.templateId }
                            Write-Warning "Active monitor create error for '$errName': $($err.messages -join '; ')"
                            $stats.HealthFailed++
                        }
                    }
                    if ($batchEnd -lt $activeTemplateArr.Count - 1) { Start-Sleep -Seconds 2 }
                }
            }
            catch {
                Write-Warning "Bulk active monitor creation failed, falling back to one-at-a-time: $_"
                foreach ($actName in $toCreateActive) {
                    if ($existingActiveNames.ContainsKey($actName)) { continue }
                    $actItem = $uniqueActiveMonitors[$actName]
                    try {
                        $actParams = @{ Type = $actItem.MonitorType; Name = $actName; ErrorAction = 'Stop' }
                        foreach ($ak in $actItem.MonitorParams.Keys) {
                            if ($ak -ne 'Name' -and $ak -ne 'Description') { $actParams[$ak] = $actItem.MonitorParams[$ak] }
                        }
                        $monLibId = Add-WUGActiveMonitor @actParams
                        if ($monLibId) {
                            $existingActiveNames[$actName] = [int]$monLibId
                            $stats.HealthCreated++
                        }
                    }
                    catch {
                        Write-Warning "Failed to create active monitor '$actName': $_"
                        $stats.HealthFailed++
                    }
                }
            }
        }

        Write-Host "  Active monitors: $($stats.HealthCreated) created, $($stats.HealthSkipped) existing, $($stats.HealthFailed) failed" -ForegroundColor $(if ($stats.HealthFailed -gt 0) { 'Yellow' } else { 'Green' })

        # ---- 2b. Create performance monitors in library (bulk) -------------
        Write-Host ""
        Write-Host "Creating performance monitor templates in WUG library..." -ForegroundColor Cyan

        $uniquePerfMonitors = @{}
        foreach ($item in $plan) {
            if ($item.ItemType -eq 'PerformanceMonitor' -and -not $uniquePerfMonitors.ContainsKey($item.Name)) {
                $uniquePerfMonitors[$item.Name] = $item
            }
        }

        $existingPerfNames = @{}
        try {
            foreach ($perfName in $uniquePerfMonitors.Keys) {
                $searchUri = "$($global:WhatsUpServerBaseURI)/api/v1/monitors/-?type=performance&view=basic&search=$([uri]::EscapeDataString($perfName))"
                $searchResult = Get-WUGAPIResponse -Uri $searchUri -Method GET -ErrorAction SilentlyContinue
                if ($searchResult.data.performanceMonitors) {
                    $exact = $searchResult.data.performanceMonitors | Where-Object { $_.name -eq $perfName } | Select-Object -First 1
                    if ($exact) {
                        $existingPerfNames[$perfName] = [int]$exact.id
                        $stats.PerfSkipped++
                    }
                }
            }
        }
        catch { Write-Verbose "Perf monitor search error: $_" }

        $toCreatePerf = @($uniquePerfMonitors.Keys | Where-Object { -not $existingPerfNames.ContainsKey($_) })
        Write-Host "  Existing: $($existingPerfNames.Count) | New: $($toCreatePerf.Count)" -ForegroundColor DarkGray

        if ($toCreatePerf.Count -gt 0) {
            $perfTemplateArr = @()
            $perfTplIdMap = @{}
            $perfTplIdx = 0
            foreach ($perfName in $toCreatePerf) {
                $perfItem = $uniquePerfMonitors[$perfName]
                $mp = $perfItem.MonitorParams
                $tplId = "perf_$perfTplIdx"
                $perfTplIdMap[$tplId] = $perfName
                $perfTplIdx++

                $bags = @(
                    @{ name = 'RdcRestApi:RestUrl';            value = "$($mp.RestApiUrl)" }
                    @{ name = 'RdcRestApi:JsonPath';           value = "$($mp.RestApiJsonPath)" }
                    @{ name = 'RdcRestApi:HttpMethod';         value = if ($mp.RestApiHttpMethod) { "$($mp.RestApiHttpMethod)" } else { 'GET' } }
                    @{ name = 'RdcRestApi:HttpTimeoutMs';      value = if ($mp.RestApiHttpTimeoutMs) { "$($mp.RestApiHttpTimeoutMs)" } else { '10000' } }
                    @{ name = 'RdcRestApi:IgnoreCertErrors';   value = if ($mp.RestApiIgnoreCertErrors) { "$($mp.RestApiIgnoreCertErrors)" } else { '1' } }
                    @{ name = 'RdcRestApi:UseAnonymousAccess'; value = if ($mp.RestApiUseAnonymousAccess) { "$($mp.RestApiUseAnonymousAccess)" } else { '1' } }
                    @{ name = 'RdcRestApi:CustomHeader';       value = if ($mp.RestApiCustomHeader) { "$($mp.RestApiCustomHeader)" } else { '' } }
                )

                $perfTemplateArr += @{
                    templateId      = $tplId
                    name            = $perfName
                    description     = 'LoadMaster REST API perf monitor (auto-created by discovery)'
                    monitorTypeInfo = @{
                        baseType = 'performance'
                        classId  = '987bb6a4-70f4-4f46-97c6-1c9dd1766437'
                    }
                    propertyBags    = $bags
                }
            }

            try {
                $batchSize = 50
                for ($bi = 0; $bi -lt $perfTemplateArr.Count; $bi += $batchSize) {
                    $batchEnd = [Math]::Min($bi + $batchSize - 1, $perfTemplateArr.Count - 1)
                    $perfBatch = @($perfTemplateArr[$bi..$batchEnd])
                    if ($perfTemplateArr.Count -gt $batchSize) {
                        $batchNum = [Math]::Floor($bi / $batchSize) + 1
                        $totalBatches = [Math]::Ceiling($perfTemplateArr.Count / $batchSize)
                        Write-Host "      Batch $batchNum/$totalBatches ($($perfBatch.Count) monitors)..." -ForegroundColor DarkGray
                    }

                    $bulkPerfResult = Add-WUGMonitorTemplate -PerformanceMonitors $perfBatch
                    if ($bulkPerfResult.idMap) {
                        foreach ($mapping in $bulkPerfResult.idMap) {
                            $tplId = $mapping.templateId
                            $resultId = $mapping.resultId
                            if ($perfTplIdMap.ContainsKey($tplId) -and $resultId) {
                                $perfName = $perfTplIdMap[$tplId]
                                $existingPerfNames[$perfName] = [int]$resultId
                                $stats.PerfCreated++
                            }
                        }
                    }
                    if ($bulkPerfResult.errors) {
                        foreach ($err in $bulkPerfResult.errors) {
                            $errName = if ($perfTplIdMap.ContainsKey($err.templateId)) { $perfTplIdMap[$err.templateId] } else { $err.templateId }
                            Write-Warning "Perf monitor create error for '$errName': $($err.messages -join '; ')"
                            $stats.PerfFailed++
                        }
                    }
                    if ($batchEnd -lt $perfTemplateArr.Count - 1) { Start-Sleep -Seconds 2 }
                }
            }
            catch {
                Write-Warning "Bulk perf monitor creation failed, falling back to one-at-a-time: $_"
                foreach ($perfName in $toCreatePerf) {
                    if ($existingPerfNames.ContainsKey($perfName)) { continue }
                    $perfItem = $uniquePerfMonitors[$perfName]
                    try {
                        $perfParams = @{ Type = 'RestApi'; Name = $perfName; ErrorAction = 'Stop' }
                        foreach ($pk in $perfItem.MonitorParams.Keys) {
                            if ($pk -ne 'Name' -and $pk -ne 'Description') { $perfParams[$pk] = $perfItem.MonitorParams[$pk] }
                        }
                        $monLibId = Add-WUGPerformanceMonitor @perfParams
                        if ($monLibId) {
                            $existingPerfNames[$perfName] = [int]$monLibId
                            $stats.PerfCreated++
                        }
                    }
                    catch {
                        Write-Warning "Failed to create perf monitor '$perfName': $_"
                        $stats.PerfFailed++
                    }
                }
            }
        }

        Write-Host "  Perf monitors: $($stats.PerfCreated) created, $($stats.PerfSkipped) existing, $($stats.PerfFailed) failed" -ForegroundColor $(if ($stats.PerfFailed -gt 0) { 'Yellow' } else { 'Green' })

        # ---- 2c-e. Create/update devices -----------------------------------
        Write-Host ""
        Write-Host "Creating/updating devices in WUG..." -ForegroundColor Cyan

        $deviceKeys = @($devicePlan.Keys | Sort-Object)
        foreach ($key in $deviceKeys) {
            $dev = $devicePlan[$key]
            $devIP = if ($dev.IP) { $dev.IP } else { '0.0.0.0' }
            $devName = "$($dev.Name) ($($dev.Type))"

            # Check if device exists
            $existingDevId = $null
            try {
                $searchDevs = @(Get-WUGDevice -SearchValue $devName -Column DisplayName -View basic)
                if ($searchDevs.Count -gt 0) {
                    $existingDevId = $searchDevs[0].id
                }
            }
            catch {
                Write-Warning "    Device lookup by name failed for '$devName': $($_.Exception.Message). A duplicate may be created."
            }

            # Try by IP if name search failed and IP is not 0.0.0.0
            if (-not $existingDevId -and $devIP -ne '0.0.0.0') {
                try {
                    $searchDevs = @(Get-WUGDevice -SearchValue $devIP -Column NetworkAddress -View basic)
                    if ($searchDevs.Count -gt 0) {
                        $existingDevId = $searchDevs[0].id
                    }
                }
                catch {
                    Write-Warning "    Device lookup by address failed for '$devIP': $($_.Exception.Message). A duplicate may be created."
                }
            }

            if ($existingDevId) {
                Write-Host "    Found: $devName (ID: $existingDevId)" -ForegroundColor DarkGray
                $stats.DevicesFound++
                $wugDeviceMap[$key] = $existingDevId
            }
            else {
                # Create new device
                Write-Host "    Creating: $devName ($devIP)" -ForegroundColor Yellow
                try {
                    $devAttrs = @()
                    if ($dev.Attrs) {
                        foreach ($ak in $dev.Attrs.Keys) {
                            $devAttrs += @{ name = $ak; value = "$($dev.Attrs[$ak])" }
                        }
                    }

                    # Collect monitor names for this device
                    $devActiveNames = @($dev.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' } | Select-Object -ExpandProperty Name -Unique)
                    $devPerfNames   = @($dev.Items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' } | Select-Object -ExpandProperty Name -Unique)

                    $splat = @{
                        displayName            = $devName
                        DeviceAddress          = $devIP
                        Hostname               = $dev.Name
                        Brand                  = 'LoadMaster'
                        Note                   = "LoadMaster $($dev.Type) (auto-created by discovery)"
                        Attributes             = $devAttrs
                        NoDefaultActiveMonitor = $true
                    }
                    if ($devActiveNames.Count -gt 0) { $splat['ActiveMonitors'] = $devActiveNames }
                    if ($devPerfNames.Count -gt 0)   { $splat['PerformanceMonitors'] = $devPerfNames }
                    if ($lmCredId) { $splat['CredentialRestApi'] = $credName }

                    $newDev = Add-WUGDeviceTemplate @splat
                    if ($newDev) {
                        $newDevId = $null
                        if ($newDev.PSObject.Properties['data']) { $newDevId = $newDev.data.idMap.resultId }
                        elseif ($newDev.PSObject.Properties['id']) { $newDevId = $newDev.id }
                        if ($newDevId) {
                            $wugDeviceMap[$key] = $newDevId
                            $stats.DevicesCreated++
                            Write-Host "    Created device (ID: $newDevId)" -ForegroundColor Green
                        }
                    }
                }
                catch {
                    Write-Warning "Failed to create device '$devName': $_"
                }
            }

            # Assign credential and monitors to existing devices
            if ($existingDevId) {
                $wugDevId = $existingDevId

                # Assign credential
                if ($lmCredId) {
                    try {
                        Set-WUGDeviceCredential -DeviceId $wugDevId -CredentialId $lmCredId -Assign
                        $stats.CredsAssigned++
                    }
                    catch { Write-Verbose "Credential assignment error for device $wugDevId : $_" }
                }

                # Assign active monitors
                $devActiveNames = @($dev.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' } | Select-Object -ExpandProperty Name -Unique)
                $activeIds = @()
                foreach ($an in $devActiveNames) {
                    if ($existingActiveNames.ContainsKey($an)) { $activeIds += $existingActiveNames[$an] }
                }
                if ($activeIds.Count -gt 0) {
                    try { Add-WUGActiveMonitorToDevice -DeviceId $wugDevId -MonitorId $activeIds } catch { Write-Verbose "Active monitor assign error: $_" }
                }

                # Assign perf monitors
                $devPerfNames = @($dev.Items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' } | Select-Object -ExpandProperty Name -Unique)
                $perfIds = @()
                foreach ($pn in $devPerfNames) {
                    if ($existingPerfNames.ContainsKey($pn)) { $perfIds += $existingPerfNames[$pn] }
                }
                if ($perfIds.Count -gt 0) {
                    try { Add-WUGPerformanceMonitorToDevice -DeviceId $wugDevId -MonitorId $perfIds -PollingIntervalMinutes 5 } catch { Write-Verbose "Perf monitor assign error: $_" }
                }
            }
        }

        Write-Host ""
        Write-Host "=== WUG Push Summary ===" -ForegroundColor Cyan
        Write-Host "  Devices created:     $($stats.DevicesCreated)" -ForegroundColor White
        Write-Host "  Devices found:       $($stats.DevicesFound)" -ForegroundColor White
        Write-Host "  Active monitors:     $($stats.HealthCreated) created, $($stats.HealthSkipped) existing" -ForegroundColor White
        Write-Host "  Perf monitors:       $($stats.PerfCreated) created, $($stats.PerfSkipped) existing" -ForegroundColor White
        Write-Host "  Credentials assigned: $($stats.CredsAssigned)" -ForegroundColor White
        Write-Host ""
    }

    '2' {
        # Export JSON
        $jsonPath = Join-Path $OutputDir "LoadMaster-Discovery-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"
        $plan | Export-DiscoveryPlan -Format JSON -Path $jsonPath -IncludeParams
        Write-Host "  Exported: $jsonPath" -ForegroundColor Green
    }

    '3' {
        # Export CSV
        $csvPath = Join-Path $OutputDir "LoadMaster-Discovery-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
        $plan | Export-DiscoveryPlan -Format CSV -Path $csvPath
        Write-Host "  Exported: $csvPath" -ForegroundColor Green
    }

    '4' {
        # Show Table
        $plan | Export-DiscoveryPlan -Format Table
    }

    '5' {
        # Dashboard
        Write-Host "Generating LoadMaster dashboard..." -ForegroundColor Cyan
        foreach ($lmHost in $LMHosts) {
            if ($LMHosts.Count -eq 1) { $dashName = 'LoadMaster-Dashboard.html' }
            else {
                $sha256 = [System.Security.Cryptography.SHA256]::Create()
                try { $hash = $sha256.ComputeHash([Text.Encoding]::UTF8.GetBytes($lmHost.ToLowerInvariant())) }
                finally { $sha256.Dispose() }
                $hostLabel = ($lmHost -replace '[^A-Za-z0-9._-]', '_')
                if ($hostLabel.Length -gt 80) { $hostLabel = $hostLabel.Substring(0, 80) }
                $suffix = ([BitConverter]::ToString($hash, 0, 8)).Replace('-', '').ToLowerInvariant()
                $dashName = "LoadMaster-Dashboard-$hostLabel-$suffix.html"
            }
            $dashPath = Join-Path $OutputDir $dashName
            $dashSplat = @{
                LMHost           = $lmHost
                LMPort           = $ApiPort
                OutputPath       = $dashPath
                IgnoreCertErrors = $true
            }
            if ($authChoice -eq '2') { $dashSplat.Credential = $credentialsByHost[$lmHost] }
            else { $dashSplat.ApiKey = $credentialsByHost[$lmHost] }
            Export-LoadMasterDashboardHtml @dashSplat
            Write-Host "Dashboard generated: $dashPath" -ForegroundColor Green

            if (-not $SkipDashboardDeployment) {
                $nmConsolePaths = @(
                    "${env:ProgramFiles(x86)}\Ipswitch\WhatsUp\Html\NmConsole"
                    "${env:ProgramFiles}\Ipswitch\WhatsUp\Html\NmConsole"
                )
                $nmConsolePath = $nmConsolePaths | Where-Object { Test-Path $_ } | Select-Object -First 1
                if ($nmConsolePath) {
                    $wugDashDir = Join-Path $nmConsolePath 'dashboards'
                    if (-not (Test-Path $wugDashDir)) { New-Item -ItemType Directory -Path $wugDashDir -Force | Out-Null }
                    $wugDashPath = Join-Path $wugDashDir $dashName
                    try {
                        Copy-Item -Path $dashPath -Destination $wugDashPath -Force
                        Write-Host "  Copied to WUG: $wugDashPath" -ForegroundColor Green
                        Write-Host "  Access via WUG web UI: /NmConsole/dashboards/$dashName" -ForegroundColor Cyan
                    }
                    catch {
                        Write-Warning "Could not copy to NmConsole (run as admin?): $_"
                    }
                    Deploy-DashboardWebConfig -Path $wugDashDir
                }
            }
        }
    }

    default {
        Write-Host "No action taken." -ForegroundColor DarkGray
    }
}
}

Write-Host ""
Write-Host "Done." -ForegroundColor Green

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCC1Y45cj0xKg1uY
# wyvieS3Ir1LqAoA5yMVo3rc6xnjAEaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCD7
# CTVmtrHq5pzqo59FncPP2TYB+4mmLw1gNRYuEVDbCDANBgkqhkiG9w0BAQEFAASC
# AgAsPY0/IwymGzSq6Co34EeGIgk5PSlMtX6Hj9oFDpWLC2t2pXaOV1lsQsLWKT/o
# UUkydAWB5rGW5EzzaHpTFPD8cctclbt/ylImSbxhWxU7seeffW7g0OmcFJttSyr9
# 28ZKWZzMf5Im0RVwwVzrK3G89ZReCEFo4mewc70efksqJm1vOt8eBds1p1y6obUy
# waKXdBJsGBJrxhYsx0mEvHoNbg2UgAvAWWNxq9xrMSF/+mP2eWAZ2Eu7IcuGOkiE
# beC+T+ijD2tAvSCsEERZWoe1+sWJ1rW+UeRvs8+GJr8KNBhVh/0wqfyGP9j79SNk
# qlGn12NX7e2m4HH/gkkoMtFLFUmRIQxcOsyvIC3KHbEFv7Y2hww9zmC/ERq9AQIz
# /ZjROInRsow8/5x2yUnvpf12MPQv/M3CuXXnsRlVQlIkJIWybh6PXkngHPBqBi4c
# Z9JXP+JJTlOGdMqH9kRikclCATjt9Wt+PG7xn7Tnf/gYNrZBMA9K3jwq3rmLkWg6
# ESfVW5derWjF2AgMSK5jArWHUZFEJWG4Pu63CeRIllKGMYpxZWBrQS2vdmWiUjbj
# 5bsWqNgY1yNlyqvhs3kjB7ozXwI74Ru6O4a008M+RxIX/5EueShCsYIMi3NJNtDW
# HoXylr0a2fSKV0Ha4wC/a9CcMw2QtTS4CMQYHuXZ7A0Yj6GCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTExNDI1MjNaMC8GCSqGSIb3DQEJBDEiBCB5MYsqyud7
# NoYIb8VYg/PkR76z8jPKnF2Y3Qn7YKtK3TANBgkqhkiG9w0BAQEFAASCAgBGTdjS
# UKglYjpuiwC3MvSJcDGRH59IGCgKdSZenyleH/ZJTfCEDnZzw0YhZSDrr06ruBS1
# wMetYjY7hlsf6R56F5hytch8z/WxKGgEIXfwuHzVveLre6+8iJL3HgtZoC+Djc4I
# pSQ6zBZJPIMumZpAXTJ97hdcZUgOz53HryHaq6KacKopG005ETKVEeRT0Ls1DJp9
# IgdoBDKnBS9ih4L39pKMO1ZnaFcOviN7AGxXFVa60LU6Gq0bnFHzxlgl599ancwB
# D/h1SMEEd4QtuXwSHTL7dkx/QtRKT06N3IZhbvx3QVNU+FeMZM3+9ijXBKv6+n5m
# 7fP3/Lpa0DduTXySVTzj+3lVs+pjb6aRT2k/n94BE00mmlv+WDg8VRyRnt0fQj9j
# tYeHtLIGEoDgCDvUJPafBl8o6hulPOwxwPaYFkyap6/U50iTfAk1oiQAp0rWfI6I
# V7F8krba4wDCv+pS/6TJf/I5xvLAzu13/cComKCfeFRE+PgIoHaaMBqwRhN+vB+/
# SpIQ0KYl1XEAxJBBTp28HU2qEOEjHU7D87pkUaBj++THuMRiDp+zqKH5RbPWBh3R
# 6OhdrBleBjiilwvkG3Ax3OI6NeBqRBuY34ivduDP6DsE6PF2BQJJ4MJfr9NZS2uJ
# BFXSZ6VYTuvi9Ehvyxbt37/cy2aW3o35S54G7A==
# SIG # End signature block
