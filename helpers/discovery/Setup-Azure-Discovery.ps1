<#
.SYNOPSIS
    Azure Discovery -- Discover resources and metrics and generate dashboards.

.DESCRIPTION
    Discovers ALL Azure resources across ALL subscriptions the service principal
    can see, enumerates available Azure Monitor metrics for each resource, and
    builds a comprehensive monitoring plan.

    Menu options:
      [1] Push to WhatsUp Gold (requires explicit strict invocation)
      [2] Export discovery plan to JSON
      [3] Export discovery plan to CSV
      [4] Show full plan table in console
      [5] Generate Azure HTML dashboard
      [6] Exit (do nothing)
      [7] Test Azure credential in WUG (add, verify, delete)

    Uses the Azure REST API directly -- zero external module dependencies.

    First Run:
      1. Prompts for collection method and Tenant ID
      2. Prompts for Application ID, Client Secret
      3. Stores service principal in DPAPI vault (encrypted)
      4. Authenticates and discovers all subscriptions, RGs, resources, and metrics
      5. Shows summary, then asks what to do

    Subsequent Runs:
      Loads service principal from vault automatically.

    Quick Start:
      1. .\Setup-Azure-Discovery.ps1                       # interactive first run
      2. .\Setup-Azure-Discovery.ps1 -Action Dashboard -NonInteractive
      3. .\Setup-Azure-Discovery.ps1 -Action TestCredential # verify WUG creds work

.PARAMETER TenantId
    Azure Tenant ID. Required for non-interactive mode.

.PARAMETER SubscriptionFilter
    Filter to a specific subscription ID or name. Pass 'all' or omit to discover
    all subscriptions. When provided, skips the interactive subscription prompt.

.PARAMETER Action
    What to do with discovery results. When specified, skips the interactive menu.
    Valid values: PushToWUG, ExportJSON, ExportCSV, ShowTable, Dashboard,
    TestCredential, None. PushToWUG and DashboardAndPush require RequireCompletePush,
    explicit tenant/subscription IDs, an existing OAuth2 REST credential, and
    ConfirmSubscriptionVisibility. Non-strict and interactive menu pushes are rejected.

.PARAMETER WUGServer
    WhatsUp Gold server address. Default: 192.168.74.74.

.PARAMETER WUGCredential
    PSCredential for WhatsUp Gold admin credentials (non-interactive WUG push).

.PARAMETER SkipDashboardDeployment
    Do not copy the generated dashboard to a local WUG installation.

.PARAMETER PlanOutputPath
    Write a redacted native discovery plan to this path.

.PARAMETER RequireCompletePush
    Require complete scoped inventory, validated monitor responses, and ownership-checked
    WUG provisioning. Existing WUG devices must match the generated identity and
    ownership marker; unrelated devices are never adopted.

.PARAMETER WUGRestCredentialId
    ID of an existing WUG OAuth2 REST credential for the Azure service principal.

.PARAMETER ConfirmSubscriptionVisibility
    Confirm that the service principal can see the entire requested subscription scope.

.PARAMETER NonInteractive
    Suppress all prompts. Uses cached vault credentials and parameter defaults.
    Defaults to Dashboard action. Ideal for scheduled task execution.
    When all key parameters are supplied (-TenantId, -SubscriptionFilter, -Action,
    -WUGServer), the script auto-uses vault credentials without prompting even
    without -NonInteractive. Use -NonInteractive to error instead of prompt when
    vault credentials are missing.

.PARAMETER MetricsTimespan
    How far back Azure Monitor looks when polling metrics.
    Wider windows help idle or lab environments where resources have sparse data.
    The interval always matches the timespan so a single aggregated bucket is returned.
    Valid values: PT1H (1 hour), PT6H (6 hours), PT12H (12 hours),
    P1D (1 day, default), P7D (7 days).
    In interactive mode the script prompts; pass this parameter to skip the prompt.

.NOTES
    WhatsUpGoldPS module is only needed for options [1] and [7] (WUG push/test).
    Zero external module dependencies -- uses Azure REST API directly.

.EXAMPLE
    .\Setup-Azure-Discovery.ps1
    # Interactive mode — prompts for everything.

.EXAMPLE
    .\Setup-Azure-Discovery.ps1 -TenantId 'xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx' -Action ExportJSON -NonInteractive
    # Scheduled mode — uses vault credentials, exports JSON, no prompts.

.EXAMPLE
    .\Setup-Azure-Discovery.ps1 -TenantId '<tenant-guid>' -SubscriptionFilter '<subscription-guid>' -Action PushToWUG -RequireCompletePush -WUGRestCredentialId 166 -ConfirmSubscriptionVisibility -NonInteractive
    # Strict push using the selected vault WUG.Server connection and an existing Azure OAuth2 credential.
#>
[CmdletBinding()]
param(
    [Alias('Target')]
    [string]$TenantId,

    [string]$SubscriptionFilter,

    [ValidateSet('PushToWUG', 'ExportJSON', 'ExportCSV', 'ShowTable', 'Dashboard', 'DashboardAndPush', 'MetricsDashboard', 'TestCredential', 'None')]
    [string]$Action,

    [string]$WUGServer = '192.168.74.74',

    [PSCredential]$WUGCredential,

    [string]$OutputPath,

    [string]$PlanOutputPath,

    [switch]$SkipDashboardDeployment,

    [switch]$RequireCompletePush,

    [ValidateRange(1, 2147483647)]
    [int]$WUGRestCredentialId,

    [switch]$ConfirmSubscriptionVisibility,

    [int]$MaxPerformanceMonitorsPerDevice = 10,

    [ValidateSet('PT1H', 'PT6H', 'PT12H', 'P1D', 'P7D')]
    [string]$MetricsTimespan = 'P1D',

    # --- Opt-in cost, quota and waste analysis -------------------------------
    [switch]$IncludeCostAndQuota,

    [string[]]$QuotaLocation = @('eastus'),

    [hashtable]$UnitPrice,

    [string]$CostReportPath,

    [switch]$NonInteractive
)

if ($RequireCompletePush) {
    $subscriptionsForPush = @($SubscriptionFilter -split '\s*,\s*' | Where-Object { $_ })
    $seenSubscriptions = @{}
    if ($Action -notin @('PushToWUG', 'DashboardAndPush') -or
        $TenantId -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or
        -not $subscriptionsForPush.Count -or -not $WUGRestCredentialId -or
        -not $ConfirmSubscriptionVisibility -or $WUGCredential) {
        throw 'Azure strict push requires an explicit tenant and subscription IDs, an existing WUG OAuth2 REST credential, a visibility confirmation, and the selected vault WUG.Server connection.'
    }
    foreach ($subscription in $subscriptionsForPush) {
        if ($subscription -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or
            $seenSubscriptions.ContainsKey($subscription)) {
            throw 'Azure strict push requires unique, valid subscription IDs.'
        }
        $seenSubscriptions[$subscription] = $true
    }
}
elseif ($Action -in @('PushToWUG', 'DashboardAndPush')) {
    throw 'Azure WUG push is disabled without -RequireCompletePush and its explicit scope, credential and visibility confirmation. No WUG changes were made.'
}
elseif ($PSBoundParameters.ContainsKey('WUGRestCredentialId') -or $ConfirmSubscriptionVisibility) {
    throw 'WUGRestCredentialId and ConfirmSubscriptionVisibility require a strict Azure push.'
}

# --- Output directory (persistent default for scheduled runs) -----------------
if (-not $OutputPath) {
    if ($NonInteractive) {
        $OutputPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output'
    } else {
        $OutputPath = $env:TEMP
    }
}
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
$OutputDir = $OutputPath

# --- Metrics timespan window --------------------------------------------------
# Controls how far back Azure Monitor looks when polling metrics.
# Wider windows help idle / lab environments where resources have sparse data.
if (-not $PSBoundParameters.ContainsKey('MetricsTimespan') -and -not $NonInteractive -and -not $Action) {
    Write-Host ""
    Write-Host "Azure metrics lookback window:" -ForegroundColor Cyan
    Write-Host "  [1] PT1H  - 1 hour   (busy production, frequent data)" -ForegroundColor White
    Write-Host "  [2] PT6H  - 6 hours" -ForegroundColor White
    Write-Host "  [3] PT12H - 12 hours" -ForegroundColor White
    Write-Host "  [4] P1D   - 1 day    (default, good for most environments)" -ForegroundColor White
    Write-Host "  [5] P7D   - 7 days   (idle labs with sparse / no traffic)" -ForegroundColor White
    Write-Host ""
    $tsChoice = Read-Host -Prompt "Choice [1-5, default: 4]"
    $MetricsTimespan = switch ($tsChoice) {
        '1' { 'PT1H' }
        '2' { 'PT6H' }
        '3' { 'PT12H' }
        '5' { 'P7D' }
        default { 'P1D' }
    }
}
Write-Host "Metrics lookback window: $MetricsTimespan" -ForegroundColor Green

# --- Load helpers (works from any directory) ----------------------------------
$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
$moduleRoot = Split-Path (Split-Path $scriptDir -Parent) -Parent
. (Join-Path $scriptDir 'DiscoveryHelpers.ps1')
. (Join-Path $scriptDir 'DiscoveryProvider-Azure.ps1')

# --- Load WhatsUpGoldPS module (repo-first, fallback to installed) ------------
try {
    $repoPsd1 = Join-Path $moduleRoot 'WhatsUpGoldPS.psd1'
    if (Test-Path $repoPsd1) { Import-Module $repoPsd1 -Force -ErrorAction Stop }
    else { Import-Module WhatsUpGoldPS -ErrorAction Stop }
}
catch { Write-Warning "Could not load WhatsUpGoldPS module: $_ — WUG actions will fail." }
# Dot-source internal helper so scripts can call Get-WUGAPIResponse directly
$apiResponsePath = Join-Path $scriptDir '..\..\functions\Get-WUGAPIResponse.ps1'
if (Test-Path $apiResponsePath) { . $apiResponsePath }

function Invoke-AzureTemporaryCredentialTest {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$TenantId,
        [Parameter(Mandatory = $true)][string]$ClientId,
        [Parameter(Mandatory = $true)][string]$ClientSecret
    )

    $name = 'Azure Discovery Test ' + [guid]::NewGuid().ToString('N')
    $testError = $null
    $createdId = $null
    $findTemporaryCredential = {
        $matches = [System.Collections.Generic.List[object]]::new()
        $nextPage = $null
        $seenPages = @{}
        do {
            $uri = "$($global:WhatsUpServerBaseURI)/api/v1/credentials/-?limit=250&search=$([uri]::EscapeDataString($name))"
            if ($nextPage) { $uri += "&pageId=$([uri]::EscapeDataString($nextPage))" }
            $page = Get-WUGAPIResponse -Uri $uri -Method GET -ErrorAction Stop
            if (-not $page -or -not $page.PSObject.Properties['data'] -or $page.data -isnot [array] -or
                -not $page.PSObject.Properties['paging'] -or -not $page.paging -or
                -not $page.paging.PSObject.Properties['size'] -or
                ($page.PSObject.Properties['success'] -and $page.success -eq $false) -or
                ($page.PSObject.Properties['errors'] -and @($page.errors | Where-Object { $_ }).Count)) {
                throw 'Credential lookup returned an incomplete response.'
            }
            $size = 0
            if (-not [int]::TryParse([string]$page.paging.size, [ref]$size) -or $size -ne $page.data.Count -or
                @($page.data | Where-Object { $null -eq $_ }).Count) {
                throw 'Credential lookup returned an inconsistent page.'
            }
            foreach ($credential in @($page.data)) {
                if ($credential -and $credential.name -ceq $name) { $matches.Add($credential) }
            }
            $nextPage = if ($page.paging.PSObject.Properties['nextPageId']) { $page.paging.nextPageId } else { $null }
            if (-not $nextPage -and $size -eq 250) { throw 'Credential lookup ended on a full page without a continuation.' }
            if ($nextPage) {
                if ($seenPages.ContainsKey([string]$nextPage)) { throw 'Credential lookup repeated a page.' }
                $seenPages[[string]$nextPage] = $true
            }
        } while ($nextPage)
        $matches.ToArray()
    }
    if (@(& $findTemporaryCredential).Count) {
        throw "Temporary credential name '$name' already exists; no credential was created."
    }
    try {
        $result = Add-WUGCredential -Name $name -Description 'Temporary Azure discovery credential test' `
            -Type azure -AzureSecureKey $ClientSecret -AzureTenantID $TenantId -AzureClientID $ClientId -ErrorAction Stop
        if ($result -and $result.PSObject.Properties['id']) { $createdId = [string]$result.id }
        if (-not $createdId) { throw 'Credential creation did not return an ID.' }
        $verified = @(Get-WUGCredential -CredentialId $createdId -ErrorAction Stop)
        if ($verified.Count -ne 1 -or $verified[0].name -cne $name -or [string]$verified[0].id -cne $createdId) {
            throw 'The created credential could not be verified by ID and name.'
        }
    }
    catch { $testError = $_.Exception.Message }
    finally {
        try {
            $matches = @(& $findTemporaryCredential)
            if ($matches.Count -gt 1) { throw 'Multiple credentials matched the temporary name.' }
            if ($matches.Count -eq 1) {
                $id = [string]$matches[0].id
                if (-not $id -or ($createdId -and $id -cne $createdId)) { throw 'Temporary credential ID is missing or inconsistent.' }
                $removed = Set-WUGCredential -CredentialId $id -Remove -Confirm:$false -ErrorAction Stop
                if (-not $removed -or $removed.success -ne $true) { throw "Deletion of credential ID '$id' was not confirmed." }
                if (@(& $findTemporaryCredential).Count -ne 0) { throw "Credential ID '$id' is still present after deletion." }
            }
            elseif ($createdId -and -not $testError) { throw 'Created credential was not found during cleanup.' }
        }
        catch {
            $cleanupError = $_.Exception.Message
            throw "Azure credential test failed or cleanup is uncertain. Check WUG for temporary credential '$name'$(if ($createdId) { " (ID $createdId)" }). Cleanup error: $cleanupError. Test error: $testError"
        }
    }
    if ($testError) { throw "Azure credential test failed: $testError. Temporary credential '$name' was not found after cleanup." }
    Write-Verbose "Azure temporary credential '$name' was verified and removed."
}

# ==============================================================================
# STEP 1: Gather target info
# ==============================================================================
Write-Host "=== Azure Discovery ===" -ForegroundColor Cyan
Write-Host ""

# ==============================================================================
# STEP 2: Service Principal Credentials (DPAPI vault)
# ==============================================================================

# --- Resolve Tenant ID --------------------------------------------------------
if (-not $TenantId) {
    # Try to find TenantId from existing vault credential (Azure.*.ServicePrincipal)
    # Use the vault path from DiscoveryHelpers which respects WUG_VAULT_SCOPE
    $vaultDir = $script:DiscoveryVaultPath
    if (-not $vaultDir) {
        # Fallback if DiscoveryHelpers not loaded yet
        if ($env:WUG_VAULT_SCOPE -eq 'LocalMachine') {
            $vaultDir = Join-Path $env:ProgramData 'WhatsUpGoldPS\Vault'
        } else {
            $vaultDir = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Vault'
        }
    }
    if (Test-Path $vaultDir) {
        $azCredFiles = Get-ChildItem -Path $vaultDir -Filter 'Azure.*.ServicePrincipal.cred' -File -ErrorAction SilentlyContinue
        if ($azCredFiles -and $azCredFiles.Count -gt 0) {
            # Extract TenantId from filename: Azure.<TenantId>.ServicePrincipal.cred
            $credName = [System.IO.Path]::GetFileNameWithoutExtension($azCredFiles[0].Name)
            $parts = $credName -split '\.', 3
            if ($parts.Count -ge 2 -and $parts[1]) {
                $TenantId = $parts[1]
                Write-Verbose "Auto-resolved TenantId from vault: $TenantId"
            }
        }
    }
}
if (-not $TenantId) {
    if ($NonInteractive) {
        Write-Error 'Tenant ID is required for non-interactive mode. Pass -TenantId or ensure Azure credentials exist in the vault.'
        return
    }
    Write-Host ""
    $tenantInput = Read-Host -Prompt "Azure Tenant ID"
    if ([string]::IsNullOrWhiteSpace($tenantInput)) {
        Write-Error 'Tenant ID is required. Exiting.'
        return
    }
    $TenantId = $tenantInput.Trim()
}

$credSplat = @{ Name = "Azure.$TenantId.ServicePrincipal"; CredType = 'AzureSP'; ProviderLabel = 'Azure' }
if ($NonInteractive) { $credSplat.NonInteractive = $true }
# Auto-use vault creds when Action is specified (no Y/R/N prompt)
if ($Action) { $credSplat.AutoUse = $true }
$AzureCred = Resolve-DiscoveryCredential @credSplat
if (-not $AzureCred) {
    Write-Error 'No Azure credentials. Exiting.'
    return
}

# --- Resolve subscription filter (optional) -----------------------------------
if (-not $PSBoundParameters.ContainsKey('SubscriptionFilter')) {
    if ($NonInteractive -or $Action) {
        # Default to all subscriptions when running automated
        $SubscriptionFilter = $TenantId
    }
    else {
        Write-Host ""
        $subInput = Read-Host -Prompt "Filter to subscription ID or name? (blank = all subscriptions)"
        $SubscriptionFilter = if ([string]::IsNullOrWhiteSpace($subInput)) { $TenantId } else { $subInput.Trim() }
    }
}
# Normalize 'all' to TenantId (meaning: discover all subscriptions)
if (-not $SubscriptionFilter -or $SubscriptionFilter -eq 'all') { $SubscriptionFilter = $TenantId }

# ==============================================================================
# STEP 2b: Early WUG connection (when -Action requires WUG)
# ==============================================================================
# When the action is known up front (PushToWUG / TestCredential), connect to
# WUG *before* discovery so the entire pipeline runs without user interruption.
$wugConnected = $false
if (-not $RequireCompletePush -and $Action -and ($Action -eq 'PushToWUG' -or $Action -eq 'DashboardAndPush' -or $Action -eq 'TestCredential')) {
    if ($WUGCredential) {
        Connect-WUGServer -serverUri $WUGServer -Credential $WUGCredential -IgnoreSSLErrors -DoNotSave -ErrorAction Stop
    }
    else {
        $wugConnection = Resolve-DiscoveryCredential -Name 'WUG.Server' -CredType WUGServer -NonInteractive
        if (-not $wugConnection -or -not $wugConnection.Server -or -not $wugConnection.Credential) {
            throw 'A WUG.Server connection is required in the selected discovery vault.'
        }
        if ($PSBoundParameters.ContainsKey('WUGServer') -and $WUGServer -ine $wugConnection.Server) {
            throw 'The selected vault WUG.Server does not match -WUGServer. WUG was not changed.'
        }
        Connect-WUGServer -serverUri $wugConnection.Server -Port $wugConnection.Port `
            -Protocol $wugConnection.Protocol -Credential $wugConnection.Credential `
            -IgnoreSSLErrors:$wugConnection.IgnoreSSL -DoNotSave -ErrorAction Stop
    }
    $wugConnected = $true
}

# ==============================================================================
# STEP 3: Discover — authenticate and enumerate Azure resources
# ==============================================================================
Write-Host ""
Write-Host "Authenticating to Azure tenant $TenantId..." -ForegroundColor Cyan

# Handle both PSCredential format (UserName="TenantId|AppId", Password=SecureString)
# and Hashtable format (TenantId, ClientId, ClientSecret) from Fields-based vault storage
if ($AzureCred -is [PSCredential]) {
    $bstrAz = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($AzureCred.Password)
    try { $plainAzSecret = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstrAz) }
    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstrAz) }
    $azParts = $AzureCred.UserName -split '\|'
    $azTenantId = $azParts[0]
    $azAppId = $azParts[1]
}
elseif ($AzureCred -is [hashtable]) {
    # Fields-based vault storage: TenantId, ClientId, ClientSecret (plaintext strings)
    $azTenantId = $AzureCred.TenantId
    $azAppId = $AzureCred.ClientId
    $plainAzSecret = $AzureCred.ClientSecret
}
else {
    if ($RequireCompletePush) { throw 'No valid Azure service principal credential is available; WUG was not changed.' }
    Write-Warning "No valid Azure service principal credential available."
    return
}
if (($RequireCompletePush -or $Action -eq 'TestCredential') -and $azTenantId -ine $TenantId) {
    throw 'The Azure vault credential tenant does not match the requested tenant; WUG was not changed.'
}
if ($Action -eq 'TestCredential') {
    Invoke-AzureTemporaryCredentialTest -TenantId $azTenantId -ClientId $azAppId -ClientSecret $plainAzSecret -ErrorAction Stop
    Write-Host 'Azure temporary credential was verified and removed.' -ForegroundColor Green
    return
}

$discoveryArgs = @{
    ProviderName = 'Azure'
    Target = @($SubscriptionFilter)
    Credential = @{ TenantId = $azTenantId; ApplicationId = $azAppId; ClientSecret = $plainAzSecret; UseRestApi = $true; MetricsTimespan = $MetricsTimespan }
}
if ($RequireCompletePush) {
    $provider = Get-DiscoveryProvider -Name 'Azure'
    if (-not $provider) { throw 'Azure strict discovery provider is not registered.' }
    $ctx = @{
        DeviceId = 1; DeviceName = $SubscriptionFilter; DeviceIP = $SubscriptionFilter
        BaseUri = 'https://management.azure.com:443'; Port = 443; Protocol = 'https'
        ProviderName = 'Azure'; AttributeValue = ''; Credential = $discoveryArgs.Credential
        ExistingMonitors = @(); IgnoreCertErrors = $false; Options = @{ RequireCompletePush = $true }
    }
    $plan = @(& $provider.DiscoverScript $ctx)
    foreach ($item in $plan) {
        $item | Add-Member -NotePropertyName 'DeviceName' -NotePropertyValue $SubscriptionFilter -Force
        $item | Add-Member -NotePropertyName 'DeviceIP' -NotePropertyValue $SubscriptionFilter -Force
        $item | Add-Member -NotePropertyName 'ProviderName' -NotePropertyValue 'Azure' -Force
    }
}
else {
    if ($NonInteractive) { $discoveryArgs.Options = @{ RequireCompleteInventory = $true } }
    $discoveryWarnings = @()
    $plan = Invoke-Discovery @discoveryArgs -WarningVariable +discoveryWarnings
}
if (-not $RequireCompletePush -and $NonInteractive -and @($discoveryWarnings | Where-Object { "$_" -like "Discovery failed for '*" }).Count -gt 0) {
    throw 'Azure discovery failed; incomplete inventory was not exported.'
}

if ($RequireCompletePush -and $plan.Count -gt 0) {
    $null = @(Get-AzureWUGDevicePlan -Plan @($plan) -SubscriptionId $subscriptionsForPush)
}
if ($PlanOutputPath) {
    $exportPlan = @()
    if ($plan) { $exportPlan = @($plan) }
    Export-DiscoveryRunnerPlan -Plan $exportPlan -Path $PlanOutputPath -ErrorAction Stop
}

if (-not $plan -or $plan.Count -eq 0) {
    if ($RequireCompletePush) { throw 'No Azure resources were discovered; no WUG push was started.' }
    Write-Warning "No items discovered. Check service principal permissions and connectivity."
    return
}

if ($RequireCompletePush) {
    $wugConnection = Resolve-DiscoveryCredential -Name 'WUG.Server' -CredType WUGServer -NonInteractive
    if (-not $wugConnection -or -not $wugConnection.Server -or -not $wugConnection.Credential) {
        throw 'A WUG.Server connection is required in the selected discovery vault.'
    }
    if ($PSBoundParameters.ContainsKey('WUGServer') -and $WUGServer -ine $wugConnection.Server) {
        throw 'The selected vault WUG.Server does not match -WUGServer. WUG was not changed.'
    }
    Connect-WUGServer -serverUri $wugConnection.Server -Port $wugConnection.Port `
        -Protocol $wugConnection.Protocol -Credential $wugConnection.Credential `
        -IgnoreSSLErrors:$wugConnection.IgnoreSSL -DoNotSave -ErrorAction Stop
    Invoke-AzureWUGProvision -Plan @($plan) -SubscriptionId $subscriptionsForPush -TenantId $azTenantId `
        -ApplicationId $azAppId -WUGRestCredentialId $WUGRestCredentialId `
        -ConfirmSubscriptionVisibility -Confirm:$false -ErrorAction Stop
    if ($Action -ne 'DashboardAndPush') { return }
    $Action = 'Dashboard'
}

# ==============================================================================
# STEP 3b: Cost, quota and waste analysis (opt-in)
# ==============================================================================
$costFindings = @()
if ($IncludeCostAndQuota) {
    $costHelpers = Join-Path $scriptDir 'CloudCostHelpers.ps1'
    if (-not (Test-Path $costHelpers)) {
        Write-Warning "CloudCostHelpers.ps1 not found; skipping cost and quota analysis."
    }
    else {
        . $costHelpers
        Write-Host ""
        Write-Host "Analyzing Azure cost, quota and waste..." -ForegroundColor Cyan

        $subScopes = @{}
        foreach ($item in $plan) {
            $subId = $item.Attributes['Azure Subscription ID']
            if (-not $subId -or $subScopes.ContainsKey($subId)) { continue }
            $subName = $item.Attributes['Azure Subscription']
            if (-not $subName) { $subName = $subId }
            $subScopes[$subId] = $subName
        }

        foreach ($subId in @($subScopes.Keys)) {
            Write-Host "  Subscription $($subScopes[$subId])..." -ForegroundColor DarkGray
            try {
                $costSplat = @{
                    SubscriptionId   = $subId
                    SubscriptionName = $subScopes[$subId]
                    QuotaLocation    = $QuotaLocation
                }
                if ($UnitPrice) { $costSplat['UnitPrice'] = $UnitPrice }
                $costFindings += @(Get-AzureCostQuotaFinding @costSplat)
            }
            catch {
                Write-Warning "  Cost analysis failed for $($subScopes[$subId]): $($_.Exception.Message)"
            }
        }

        if ($costFindings.Count -gt 0) {
            Get-CloudCostSummary -Finding $costFindings | Format-Table -AutoSize | Out-String -Width 160 | Write-Host
            $costFindings | Where-Object { $_.Status -eq 'Fail' -or $_.Status -eq 'Warn' } |
                Select-Object Category, Check, Status, Value, Resource |
                Format-Table -AutoSize | Out-String -Width 160 | Write-Host

            if (-not $CostReportPath) { $CostReportPath = Join-Path $OutputDir 'Azure-Cost-Quota.html' }
            try {
                Export-CloudCostDashboard -Finding $costFindings -OutputPath $CostReportPath -ReportTitle 'Azure Cost and Quota' | Out-Null
                Write-Host "  Cost report: $CostReportPath" -ForegroundColor Green
            }
            catch {
                Write-Warning "  Could not render cost dashboard: $($_.Exception.Message)"
            }
        }
        else {
            Write-Host "  No cost or quota findings returned." -ForegroundColor DarkGray
        }
    }
}

# ==============================================================================
# STEP 4: Show the plan
# ==============================================================================

$devicePlan = [ordered]@{}

foreach ($item in $plan) {
    $resName = $item.Attributes['ComputedDisplayName']
    $key = "resource:$($item.Attributes['Azure Subscription ID']):$resName"

    if (-not $devicePlan.Contains($key)) {
        $devicePlan[$key] = @{
            Name     = $resName
            IP       = $item.Attributes['Azure.IPAddress']
            Type     = $item.Attributes['Cloud Type']
            Location = $item.Attributes['Azure Location']
            Sub      = $item.Attributes['Azure Subscription ID']
            RG       = $item.Attributes['Azure Resource Group']
            State    = $item.Attributes['Azure.State']
            Attrs    = $item.Attributes
            Items    = [System.Collections.ArrayList]@()
        }
    }
    [void]$devicePlan[$key].Items.Add($item)
}

$withIP    = @($devicePlan.Values | Where-Object { $_.IP })
$withoutIP = @($devicePlan.Values | Where-Object { -not $_.IP })

$activeCount = @($plan | Where-Object { $_.ItemType -eq 'ActiveMonitor' }).Count
$perfCount   = @($plan | Where-Object { $_.ItemType -eq 'PerformanceMonitor' }).Count

$uniqueSubs = @($devicePlan.Values | ForEach-Object { $_.Sub } | Select-Object -Unique)
$uniqueRGs  = @($devicePlan.Values | ForEach-Object { $_.RG } | Select-Object -Unique)
$uniqueLocs = @($devicePlan.Values | ForEach-Object { $_.Location } | Select-Object -Unique)

# Count metrics from plan items
$resWithMetrics = @($devicePlan.Values | Where-Object { $_.Attrs['Azure.MetricCount'] }).Count

Write-Host ""
Write-Host "Discovery complete!" -ForegroundColor Green
Write-Host "  Resources:             $($devicePlan.Count)" -ForegroundColor White
Write-Host "  Resources (with IP):   $($withIP.Count)" -ForegroundColor White
Write-Host "  Resources (no IP):     $($withoutIP.Count) (will be added as 0.0.0.0 cloud resources)" -ForegroundColor White
Write-Host "  Resources with metrics: $resWithMetrics" -ForegroundColor White
Write-Host "  Subscriptions:         $($uniqueSubs.Count)" -ForegroundColor White
Write-Host "  Resource Groups:       $($uniqueRGs.Count)" -ForegroundColor White
Write-Host "  Locations:             $($uniqueLocs.Count)" -ForegroundColor White
Write-Host ""
Write-Host "  Active monitors (health):           $activeCount  ($($devicePlan.Count) assignments)" -ForegroundColor White
Write-Host "  Performance monitors (confirmed):   $perfCount  (idle metrics with no data in P1D window were dropped)" -ForegroundColor White
Write-Host "  Total plan items:                   $($plan.Count)" -ForegroundColor White
Write-Host ""

$devicePlan.Values | Sort-Object @{E={$_.Type}}, @{E={$_.Name}} |
    Select-Object -First 50 |
    ForEach-Object {
        $mc = $_.Attrs['Azure.MetricCount']
        [PSCustomObject]@{
            Resource = $_.Name
            Type     = $_.Type
            IP       = if ($_.IP) { $_.IP } else { '0.0.0.0' }
            Location = $_.Location
            State    = $_.State
            Metrics  = if ($mc) { $mc } else { '0' }
            Monitors = $_.Items.Count
        }
    } |
    Format-Table -AutoSize

if ($devicePlan.Count -gt 50) {
    Write-Host "  ... and $($devicePlan.Count - 50) more resources (use option [4] to see all)" -ForegroundColor Gray
}

# ==============================================================================
# STEP 5: Export or push to WUG
# ==============================================================================

# --- Map Action parameter to menu choice number ---
$choice = $null
if ($Action) {
    switch ($Action) {
        'PushToWUG'         { $choice = '1' }
        'ExportJSON'        { $choice = '2' }
        'ExportCSV'         { $choice = '3' }
        'ShowTable'         { $choice = '4' }
        'Dashboard'         { $choice = '5' }
        'MetricsDashboard'  { $choice = '8' }
        'TestCredential'    { $choice = '7' }
        'None'              { $choice = '6' }
        'DashboardAndPush'  { $choice = '9' }
    }
}

if (-not $choice -and $NonInteractive) { $choice = '5' }

if (-not $choice) {
    Write-Host "What would you like to do?" -ForegroundColor Cyan
    Write-Host "  [1] Push to WhatsUp Gold (requires explicit strict invocation)"
    Write-Host "  [2] Export plan to JSON file"
    Write-Host "  [3] Export plan to CSV file"
    Write-Host "  [4] Show full plan table"
    Write-Host "  [5] Generate Azure HTML dashboard"
    Write-Host "  [6] Exit (do nothing)"
    Write-Host "  [7] Test Azure credential in WUG (add + verify + remove)"
    Write-Host "  [8] Generate Validated Metrics HTML dashboard"
    Write-Host "  [9] Dashboard + Push to WUG (requires explicit strict invocation)"
    Write-Host ""
    $choice = Read-Host -Prompt "Choice [1-9]"
}
if ($choice -in @('1', '9')) {
    throw 'Azure WUG push is disabled from the interactive menu. Invoke an explicit strict action with -RequireCompletePush, scope, credential and visibility confirmation. No WUG changes were made.'
}

# Handle DashboardAndPush: run Dashboard then PushToWUG sequentially
if ($choice -eq '9') {
    $actionsToRun = @('5', '1')
} else {
    $actionsToRun = @($choice)
}

foreach ($currentChoice in $actionsToRun) {
switch ($currentChoice) {
    '1' {
        # ==================================================================
        # PUSH TO WHATSUP GOLD
        #
        # Strategy:
        #   1. Connect to WUG
        #   2. Create Azure credential in WUG library from vault SP
        #   3. Add each resource as a "cloud resource" device (0.0.0.0 if
        #      no IP) with Azure attributes + AzureResourceID
        #   4. Assign the Azure credential to each device
        #   5. Create REST API monitors (active + perf) per metric
        #   6. Set device roles for Azure Cloud
        # ==================================================================
        if (-not $wugConnected) {
            if ($WUGCredential) {
                Connect-WUGServer -serverUri $WUGServer -Credential $WUGCredential -IgnoreSSLErrors
            }
            else {
                Connect-WUGServer -AutoConnect -IgnoreSSLErrors
            }
        }

        # -- Step 1: Create Azure credential in WUG --------------------------
        Write-Host ""
        Write-Host "Creating Azure credential in WUG..." -ForegroundColor Cyan

        $azCredName = "Azure SP - $TenantId"
        $wugAzCredId = $null

        # Check if credential already exists
        try {
            $existingCreds = @(Get-WUGCredential -Type azure)
            $matchCred = $existingCreds | Where-Object { $_.name -eq $azCredName } | Select-Object -First 1
            if ($matchCred) {
                $wugAzCredId = $matchCred.id
                Write-Host "  Found existing Azure credential '$azCredName' (ID: $wugAzCredId)" -ForegroundColor Green
            }
        }
        catch { Write-Verbose "Credential search returned error: $_" }

        if (-not $wugAzCredId) {
            # Use pre-extracted SP credentials (supports both PSCredential and Hashtable formats)
            try {
                $credResult = Add-WUGCredential -Name $azCredName `
                    -Description "Azure Service Principal for tenant $TenantId (auto-created by discovery)" `
                    -Type azure `
                    -AzureSecureKey $plainAzSecret `
                    -AzureTenantID $azTenantId `
                    -AzureClientID $azAppId

                if ($credResult) {
                    if ($credResult.PSObject.Properties['data']) {
                        $wugAzCredId = $credResult.data.idMap.resultId
                    }
                    elseif ($credResult.PSObject.Properties['resourceId']) {
                        $wugAzCredId = $credResult.resourceId
                    }
                    elseif ($credResult.PSObject.Properties['id']) {
                        $wugAzCredId = $credResult.id
                    }
                }
                Write-Host "  Created Azure credential '$azCredName' (ID: $wugAzCredId)" -ForegroundColor Green
            }
            catch {
                Write-Warning "Failed to create Azure credential in WUG: $_"
                Write-Host "  Monitors will be created but may need manual credential assignment." -ForegroundColor Yellow
            }

        }

        # -- Step 1b: Create REST API credential (OAuth2) in WUG --------------
        Write-Host ""
        Write-Host "Creating REST API (OAuth2) credential in WUG..." -ForegroundColor Cyan

        $restCredName = "Azure REST API - $TenantId"
        $wugRestCredId = $null

        # Search for existing REST API credentials — first exact name, then any with 'azure' in name
        try {
            $existingRestCreds = @(Get-WUGCredential -Type restapi -View details)
            # 1) Exact name match
            $matchRestCred = $existingRestCreds | Where-Object { $_.name -eq $restCredName } | Select-Object -First 1
            if ($matchRestCred) {
                $wugRestCredId = $matchRestCred.id
                Write-Host "  Found existing REST API credential '$restCredName' (ID: $wugRestCredId)" -ForegroundColor Green
            }
            else {
                # 2) Any REST API credential with 'azure' in the name
                $azureRestCred = $existingRestCreds | Where-Object { $_.name -match 'azure' } | Select-Object -First 1
                if ($azureRestCred) {
                    $wugRestCredId = $azureRestCred.id
                    $restCredName = $azureRestCred.name
                    Write-Host "  Found existing Azure REST API credential '$restCredName' (ID: $wugRestCredId)" -ForegroundColor Green
                }
            }
        }
        catch { Write-Verbose "REST API credential search returned error: $_" }

        if (-not $wugRestCredId) {
            # No existing credential found — try to create one (use pre-extracted SP credentials)
            try {
                $restCredResult = Add-WUGCredential -Name $restCredName `
                    -Description "Azure OAuth2 client_credentials for tenant $TenantId (auto-created by discovery)" `
                    -Type restapi `
                    -RestApiAuthType '1' `
                    -RestApiGrantType '0' `
                    -RestApiTokenUrl "https://login.microsoftonline.com/$azTenantId/oauth2/v2.0/token" `
                    -RestApiClientId $azAppId `
                    -RestApiClientSecret $plainAzSecret `
                    -RestApiScope 'https://management.azure.com/.default'

                if ($restCredResult) {
                    if ($restCredResult.PSObject.Properties['data']) {
                        $wugRestCredId = $restCredResult.data.idMap.resultId
                    }
                    elseif ($restCredResult.PSObject.Properties['resourceId']) {
                        $wugRestCredId = $restCredResult.resourceId
                    }
                    elseif ($restCredResult.PSObject.Properties['id']) {
                        $wugRestCredId = $restCredResult.id
                    }
                }
                if ($wugRestCredId) {
                    Write-Host "  Created REST API credential '$restCredName' (ID: $wugRestCredId)" -ForegroundColor Green
                }
                else {
                    Write-Warning "Add-WUGCredential returned no ID for REST API credential."
                }
            }
            catch {
                # Creation failed (likely 400 = duplicate name) — re-search
                Write-Verbose "REST API credential create failed: $_ — re-searching..."
                try {
                    $allCreds = @(Get-WUGCredential -View details)
                    # Try exact name first, then any with 'azure' in name
                    $matchRetry = $allCreds | Where-Object { $_.name -eq $restCredName } | Select-Object -First 1
                    if (-not $matchRetry) {
                        $matchRetry = $allCreds | Where-Object { $_.name -match 'azure' -and $_.type -eq 'restapi' } | Select-Object -First 1
                    }
                    if (-not $matchRetry) {
                        $matchRetry = $allCreds | Where-Object { $_.name -match 'azure' } | Select-Object -First 1
                    }
                    if ($matchRetry) {
                        $wugRestCredId = $matchRetry.id
                        $restCredName = $matchRetry.name
                        Write-Host "  Found existing REST API credential '$restCredName' (ID: $wugRestCredId)" -ForegroundColor Green
                    }
                    else {
                        Write-Warning "Failed to create REST API credential and cannot find existing one."
                    }
                }
                catch {
                    Write-Warning "Failed to search for REST API credential in WUG: $_"
                }
            }

            # Clean up secret from memory
            $plainRestAzSecret = $null
        }

        # Clean up Azure secret from memory (deferred from Step 1)
        $plainWugAzSecret = $null

        # -- Step 2: Bulk create monitors + devices --------------------------------
        # Strategy:
        #   2a. Collect all unique active (health) monitors → create in library
        #   2b. Collect all unique perf monitors → create in library (no DeviceId)
        #   2c. Identify existing vs new devices
        #   2d. Build device templates for new devices with monitor names → Add-WUGDeviceTemplates (bulk PATCH)
        #   2e. Handle existing devices (cred assign + monitor catch-up)
        Write-Host ""
        Write-Host "Preparing bulk operations..." -ForegroundColor Cyan

        $stats = @{
            DevicesCreated  = 0
            DevicesFound    = 0
            CloudDevices    = 0
            CredsAssigned   = 0
            HealthCreated   = 0
            HealthSkipped   = 0
            HealthFailed    = 0
            PerfCreated     = 0
            PerfSkipped     = 0
            PerfFailed      = 0
        }
        $wugDeviceMap = @{}
        $deviceKeys = @($devicePlan.Keys)
        $devTotal = $deviceKeys.Count

        # ---- 2a: Create active (health) monitors in library --------------------
        Write-Host "  Creating active monitors in library..." -ForegroundColor Cyan
        $uniqueActiveMonitors = @{}  # monitorName -> item (deduplicated)
        foreach ($key in $deviceKeys) {
            $dev = $devicePlan[$key]
            foreach ($actItem in @($dev.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' })) {
                $actName = $actItem.Name
                if (-not $actName -or $uniqueActiveMonitors.ContainsKey($actName)) { continue }
                if (-not $actItem.MonitorParams -or $actItem.MonitorParams.Count -eq 0) { continue }
                $uniqueActiveMonitors[$actName] = $actItem
            }
        }

        # One library read: per-name search returns device assignments, which never match by name.
        $existingActiveNames = @{}  # name -> monitor library id
        try {
            $activeLibrary = Get-WUGMonitorLibraryMap -Type active
            foreach ($actName in @($uniqueActiveMonitors.Keys)) {
                if ($activeLibrary.ContainsKey($actName)) {
                    $existingActiveNames[$actName] = [int]$activeLibrary[$actName]
                    $stats.HealthSkipped++
                }
            }
        }
        catch {
            Write-Warning "    Could not read the active monitor library: $($_.Exception.Message). Monitors may be created again."
        }

        # Create missing active monitors via bulk Add-WUGMonitorTemplate
        $toCreateActive = @($uniqueActiveMonitors.Keys | Where-Object { -not $existingActiveNames.ContainsKey($_) })
        if ($toCreateActive.Count -gt 0) {
            Write-Host "    Creating $($toCreateActive.Count) new active monitors (bulk)..." -ForegroundColor DarkGray

            # Build template objects for the bulk API
            $activeTemplates = @()
            $actTplIdMap = @{}  # templateId -> monitorName
            $actTplIdx = 0
            foreach ($actName in $toCreateActive) {
                $actItem = $uniqueActiveMonitors[$actName]
                $mp = $actItem.MonitorParams
                $tplId = "act_$actTplIdx"
                $actTplIdMap[$tplId] = $actName
                $actTplIdx++

                # Map RestApi params to property bags (all health monitors are RestApi type)
                $bags = @(
                    @{ name = 'MonRestApi:RestUrl';                 value = "$($mp.RestApiUrl)" }
                    @{ name = 'MonRestApi:HttpMethod';              value = if ($mp.RestApiMethod) { "$($mp.RestApiMethod)" } else { 'GET' } }
                    @{ name = 'MonRestApi:HttpTimeoutMs';           value = if ($mp.RestApiTimeoutMs) { "$($mp.RestApiTimeoutMs)" } else { '10000' } }
                    @{ name = 'MonRestApi:IgnoreCertErrors';        value = '0' }
                    @{ name = 'MonRestApi:UseAnonymousAccess';      value = if ($mp.RestApiUseAnonymous) { "$($mp.RestApiUseAnonymous)" } else { '0' } }
                    @{ name = 'MonRestApi:CustomHeader';            value = '' }
                    @{ name = 'MonRestApi:DownIfResponseCodeIsIn';  value = if ($mp.RestApiDownIfResponseCodeIsIn) { "$($mp.RestApiDownIfResponseCodeIsIn)" } else { '[]' } }
                    @{ name = 'MonRestApi:ComparisonList';          value = if ($mp.RestApiComparisonList) { "$($mp.RestApiComparisonList)" } else { '[]' } }
                    @{ name = 'Cred:Type';                          value = '8192' }
                )

                $activeTemplates += @{
                    templateId      = $tplId
                    name            = $actName
                    description     = 'RestApi Monitor created via Add-WUGActiveMonitor function'
                    useInDiscovery  = $false
                    monitorTypeInfo = @{
                        baseType = 'active'
                        classId  = 'f0610672-d515-4268-bd21-ac5ebb1476ff'
                    }
                    propertyBags    = $bags
                }
            }

            try {
                # Batch into groups of 50 to avoid overloading WUG
                $batchSize = 50
                for ($bi = 0; $bi -lt $activeTemplates.Count; $bi += $batchSize) {
                    $batchEnd = [Math]::Min($bi + $batchSize - 1, $activeTemplates.Count - 1)
                    $actBatch = @($activeTemplates[$bi..$batchEnd])
                    if ($activeTemplates.Count -gt $batchSize) {
                        $batchNum = [Math]::Floor($bi / $batchSize) + 1
                        $totalBatches = [Math]::Ceiling($activeTemplates.Count / $batchSize)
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

                    if ($batchEnd -lt $activeTemplates.Count - 1) {
                        Start-Sleep -Seconds 2
                    }
                }
            }
            catch {
                Write-Warning "Bulk active monitor creation failed, falling back to one-at-a-time: $_"
                # Fallback: create one at a time
                $actIdx = 0
                foreach ($actName in $toCreateActive) {
                    if ($existingActiveNames.ContainsKey($actName)) { continue }
                    $actIdx++
                    $actItem = $uniqueActiveMonitors[$actName]
                    Write-Progress -Activity 'Creating Active Monitors' `
                        -Status "$actIdx / $($toCreateActive.Count) - $actName" `
                        -PercentComplete ([Math]::Round(($actIdx / $toCreateActive.Count) * 100))
                    try {
                        $actParams = @{
                            Type        = $actItem.MonitorType
                            Name        = $actName
                            ErrorAction = 'Stop'
                        }
                        foreach ($ak in $actItem.MonitorParams.Keys) {
                            if ($ak -ne 'Name' -and $ak -ne 'Description') {
                                $actParams[$ak] = $actItem.MonitorParams[$ak]
                            }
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
                Write-Progress -Activity 'Creating Active Monitors' -Completed
            }
        }
        Write-Host "    Active monitors: $($stats.HealthCreated) created, $($stats.HealthSkipped) existing, $($stats.HealthFailed) failed" -ForegroundColor DarkGray

        # Reconcile: re-read the library to catch monitors the bulk creation tracking may have missed
        try {
            $activeLibrary = Get-WUGMonitorLibraryMap -Type active
            $reconciled = 0
            foreach ($libName in @($activeLibrary.Keys | Where-Object { $_ -like 'Azure Health -*' })) {
                if (-not $existingActiveNames.ContainsKey($libName)) {
                    $existingActiveNames[$libName] = [int]$activeLibrary[$libName]
                    $reconciled++
                }
            }
            if ($reconciled -gt 0) {
                Write-Host "    Reconciled $reconciled active monitors from library" -ForegroundColor DarkGray
            }
        }
        catch { Write-Warning "    Active monitor reconciliation failed: $($_.Exception.Message)" }

        # ---- 2b: Create perf monitors in library (no DeviceId) -----------------
        Write-Host "  Creating performance monitors in library..." -ForegroundColor Cyan
        $uniquePerfMonitors = @{}  # monitorName -> item (deduplicated)
        foreach ($key in $deviceKeys) {
            $dev = $devicePlan[$key]
            foreach ($perfItem in @($dev.Items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' })) {
                $monName = $perfItem.Name
                if (-not $monName -or $uniquePerfMonitors.ContainsKey($monName)) { continue }
                $uniquePerfMonitors[$monName] = $perfItem
            }
        }

        # Check which already exist in library
        $existingPerfNames = @{}  # name -> monitor library id
        try {
            $perfLibrary = Get-WUGMonitorLibraryMap -Type performance
            foreach ($libName in @($perfLibrary.Keys | Where-Object { $_ -like 'Azure -*' })) {
                $existingPerfNames[$libName] = $perfLibrary[$libName]
            }
        }
        catch { Write-Warning "    Could not read the performance monitor library: $($_.Exception.Message)" }

        $toCreatePerf = @($uniquePerfMonitors.Keys | Where-Object { -not $existingPerfNames.ContainsKey($_) })
        $perfAlreadyExist = $uniquePerfMonitors.Count - $toCreatePerf.Count
        $stats.PerfSkipped += $perfAlreadyExist

        # Create missing perf monitors via bulk Add-WUGMonitorTemplate (library-only, no DeviceId)
        if ($toCreatePerf.Count -gt 0) {
            Write-Host "    Creating $($toCreatePerf.Count) new perf monitors (bulk)..." -ForegroundColor DarkGray

            # Build template objects for the bulk API
            $perfTemplates = @()
            $perfTplIdMap = @{}  # templateId -> monitorName
            $perfTplIdx = 0
            foreach ($monName in $toCreatePerf) {
                $perfItem = $uniquePerfMonitors[$monName]
                $mp = $perfItem.MonitorParams
                $tplId = "perf_$perfTplIdx"
                $perfTplIdMap[$tplId] = $monName
                $perfTplIdx++

                # Map RestApi params to property bags (all perf monitors are RestApi type)
                $bags = @(
                    @{ name = 'RdcRestApi:RestUrl';            value = "$($mp.RestApiUrl)" }
                    @{ name = 'RdcRestApi:JsonPath';           value = "$($mp.RestApiJsonPath)" }
                    @{ name = 'RdcRestApi:HttpMethod';         value = if ($mp.RestApiHttpMethod) { "$($mp.RestApiHttpMethod)" } else { 'GET' } }
                    @{ name = 'RdcRestApi:HttpTimeoutMs';      value = if ($mp.RestApiHttpTimeoutMs) { "$($mp.RestApiHttpTimeoutMs)" } else { '10000' } }
                    @{ name = 'RdcRestApi:IgnoreCertErrors';   value = '0' }
                    @{ name = 'RdcRestApi:UseAnonymousAccess'; value = if ($mp.RestApiUseAnonymousAccess) { "$($mp.RestApiUseAnonymousAccess)" } else { '0' } }
                    @{ name = 'RdcRestApi:CustomHeader';       value = '' }
                )

                $perfTemplates += @{
                    templateId      = $tplId
                    name            = $monName
                    description     = 'RestApi performance monitor created via Add-WUGPerformanceMonitor'
                    monitorTypeInfo = @{
                        baseType = 'performance'
                        classId  = '987bb6a4-70f4-4f46-97c6-1c9dd1766437'
                    }
                    propertyBags    = $bags
                }
            }

            try {
                # Batch into groups of 50 to avoid overloading WUG
                $batchSize = 50
                for ($bi = 0; $bi -lt $perfTemplates.Count; $bi += $batchSize) {
                    $batchEnd = [Math]::Min($bi + $batchSize - 1, $perfTemplates.Count - 1)
                    $perfBatch = @($perfTemplates[$bi..$batchEnd])
                    $batchNum = [Math]::Floor($bi / $batchSize) + 1
                    $totalBatches = [Math]::Ceiling($perfTemplates.Count / $batchSize)
                    Write-Host "      Batch $batchNum/$totalBatches ($($perfBatch.Count) monitors)..." -ForegroundColor DarkGray

                    $bulkPerfResult = Add-WUGMonitorTemplate -PerformanceMonitors $perfBatch
                    if ($bulkPerfResult.idMap) {
                        foreach ($mapping in $bulkPerfResult.idMap) {
                            $tplId = $mapping.templateId
                            $resultId = $mapping.resultId
                            if ($perfTplIdMap.ContainsKey($tplId) -and $resultId) {
                                $monName = $perfTplIdMap[$tplId]
                                $existingPerfNames[$monName] = "$resultId"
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

                    # Brief pause between batches to let WUG process
                    if ($batchEnd -lt $perfTemplates.Count - 1) {
                        Start-Sleep -Seconds 2
                    }
                }
            }
            catch {
                Write-Warning "Bulk perf monitor creation failed, falling back to one-at-a-time: $_"
                # Fallback: create one at a time
                $perfIdx = 0
                foreach ($monName in $toCreatePerf) {
                    if ($existingPerfNames.ContainsKey($monName)) { continue }
                    $perfIdx++
                    $perfItem = $uniquePerfMonitors[$monName]
                    Write-Progress -Activity 'Creating Perf Monitors' `
                        -Status "$perfIdx / $($toCreatePerf.Count)" `
                        -PercentComplete ([Math]::Round(($perfIdx / $toCreatePerf.Count) * 100))
                    try {
                        $perfParams = @{
                            Type        = $perfItem.MonitorType
                            Name        = $monName
                            ErrorAction = 'Stop'
                        }
                        foreach ($pk in $perfItem.MonitorParams.Keys) {
                            if ($pk -notin @('Name', 'Description', 'LastValue', 'LastTimestamp', 'MetricUnit') -and $pk -notlike '_*') {
                                $perfParams[$pk] = $perfItem.MonitorParams[$pk]
                            }
                        }
                        $result = Add-WUGPerformanceMonitor @perfParams
                        if ($result -and $result.MonitorId) {
                            $existingPerfNames[$monName] = "$($result.MonitorId)"
                            $stats.PerfCreated++
                        }
                    }
                    catch {
                        if ($_.Exception.Message -match 'already exists|duplicate') {
                            $stats.PerfSkipped++
                        }
                        else {
                            Write-Verbose "Failed to create perf monitor '$monName': $($_.Exception.Message)"
                            $stats.PerfFailed++
                        }
                    }
                }
                Write-Progress -Activity 'Creating Perf Monitors' -Completed
            }
        }
        Write-Host "    Perf monitors: $($stats.PerfCreated) created, $($stats.PerfSkipped) existing, $($stats.PerfFailed) failed" -ForegroundColor DarkGray

        # Reconcile: re-read the library to catch perf monitors the bulk creation tracking may have missed
        try {
            $perfLibraryAll = Get-WUGMonitorLibraryMap -Type performance
            $reconciledPerf = 0
            foreach ($libName in @($perfLibraryAll.Keys | Where-Object { $_ -like 'Azure -*' })) {
                if (-not $existingPerfNames.ContainsKey($libName)) {
                    $existingPerfNames[$libName] = "$($perfLibraryAll[$libName])"
                    $reconciledPerf++
                }
            }
            if ($reconciledPerf -gt 0) {
                Write-Host "    Reconciled $reconciledPerf perf monitors from library" -ForegroundColor DarkGray
            }
        }
        catch { Write-Warning "    Perf monitor reconciliation failed: $($_.Exception.Message)" }

        # ---- 2c: Identify existing vs new devices ------------------------------
        Write-Host "  Checking for existing devices..." -ForegroundColor Cyan
        $existingDevices = @{}   # key -> deviceId
        $newDeviceKeys   = [System.Collections.Generic.List[string]]::new()

        $devIdx = 0
        foreach ($key in $deviceKeys) {
            $devIdx++
            $dev = $devicePlan[$key]
            $addIP = if ($dev.IP) { $dev.IP } else { '0.0.0.0' }
            $displayName = "$($dev.Name) ($($dev.Type))"

            Write-Progress -Activity 'Checking existing devices' `
                -Status "$devIdx / $devTotal - $($dev.Name)" `
                -PercentComplete ([Math]::Round(($devIdx / $devTotal) * 100))

            $deviceId = $null
            try {
                $searchResults = @(Get-WUGDevice -SearchValue $dev.Name)
                if ($searchResults.Count -gt 0) {
                    $existingDevice = $searchResults | Where-Object {
                        $_.displayName -eq $dev.Name -or
                        $_.displayName -eq $displayName -or
                        $_.hostName -eq $dev.Name
                    } | Select-Object -First 1
                    if ($existingDevice) { $deviceId = $existingDevice.id }
                }
                if (-not $deviceId -and $dev.IP) {
                    $searchResults = @(Get-WUGDevice -SearchValue $addIP)
                    if ($searchResults.Count -gt 0) {
                        $match = $searchResults | Where-Object {
                            $_.networkAddress -eq $addIP -or $_.hostName -eq $addIP
                        } | Select-Object -First 1
                        if ($match) { $deviceId = $match.id }
                    }
                }
            }
            catch { Write-Verbose "Search for '$($dev.Name)' returned error: $_" }

            if ($deviceId) {
                $existingDevices[$key] = $deviceId
                $wugDeviceMap[$key] = $deviceId
                $stats.DevicesFound++
            }
            else {
                if ($dev.Name) {
                    $newDeviceKeys.Add($key)
                }
            }
        }
        Write-Progress -Activity 'Checking existing devices' -Completed
        Write-Host "    Found $($stats.DevicesFound) existing, $($newDeviceKeys.Count) new to create" -ForegroundColor DarkGray

        # ---- 2d: Create devices one by one via Add-WUGDeviceTemplate -----------
        if ($newDeviceKeys.Count -gt 0) {
            Write-Host "  Creating $($newDeviceKeys.Count) devices..." -ForegroundColor Yellow
            $devIdx = 0

            foreach ($key in $newDeviceKeys) {
                $devIdx++
                $dev = $devicePlan[$key]
                $addIP = if ($dev.IP) { $dev.IP } else { '0.0.0.0' }
                $displayName = "$($dev.Name) ($($dev.Type))"

                Write-Progress -Activity 'Creating devices' `
                    -Status "$devIdx / $($newDeviceKeys.Count) - $displayName" `
                    -PercentComplete ([Math]::Round(($devIdx / $newDeviceKeys.Count) * 100))

                # Build attributes array
                $devAttrs = @()
                foreach ($attrName in $dev.Attrs.Keys) {
                    $attrVal = $dev.Attrs[$attrName]
                    if ($attrVal) { $devAttrs += @{ name = $attrName; value = "$attrVal" } }
                }

                # Collect unique active monitor names
                $actNames = @()
                $seenActNames = @{}
                foreach ($actItem in @($dev.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' })) {
                    if ($actItem.Name -and $existingActiveNames.ContainsKey($actItem.Name) -and -not $seenActNames.ContainsKey($actItem.Name)) {
                        $actNames += $actItem.Name
                        $seenActNames[$actItem.Name] = $true
                    }
                }

                # Collect unique performance monitor names
                $perfNames = @()
                $seenPerfNames = @{}
                foreach ($perfItem in @($dev.Items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' })) {
                    if ($perfItem.Name -and $existingPerfNames.ContainsKey($perfItem.Name) -and -not $seenPerfNames.ContainsKey($perfItem.Name)) {
                        $perfNames += $perfItem.Name
                        $seenPerfNames[$perfItem.Name] = $true
                    }
                }

                # Cap performance monitors per device if limit is set
                if ($MaxPerformanceMonitorsPerDevice -gt 0 -and $perfNames.Count -gt $MaxPerformanceMonitorsPerDevice) {
                    Write-Verbose "Capping perf monitors for '$displayName': $($perfNames.Count) -> $MaxPerformanceMonitorsPerDevice"
                    $perfNames = $perfNames | Select-Object -First $MaxPerformanceMonitorsPerDevice
                }

                # Skip devices with no monitors at all
                if ($actNames.Count -eq 0 -and $perfNames.Count -eq 0) {
                    Write-Verbose "Skipping '$displayName' — no monitors to assign."
                    continue
                }

                $devNote = "Azure $($dev.Type) cloud resource (auto-created by discovery)"

                # Build splat for Add-WUGDeviceTemplate
                $splat = @{
                    displayName   = $displayName
                    DeviceAddress = $addIP
                    Hostname      = $dev.Name
                    Brand         = 'Azure'
                    Note          = $devNote
                }

                if ($devAttrs.Count -gt 0) { $splat['Attributes'] = $devAttrs }
                if ($azCredName -and $wugAzCredId)    { $splat['CredentialAzure']   = $azCredName }
                if ($restCredName -and $wugRestCredId) { $splat['CredentialRestApi'] = $restCredName }

                if ($actNames.Count -gt 0) {
                    $splat['ActiveMonitors'] = $actNames
                } else {
                    # No health monitor for this resource type — skip default Ping
                    $splat['NoDefaultActiveMonitor'] = $true
                }

                if ($perfNames.Count -gt 0) {
                    # Don't include perf monitors in the device template — the template API
                    # doesn't support pollingIntervalMinutes, so monitors get the default 10 min.
                    # Instead we assign them separately after creation using
                    # Add-WUGPerformanceMonitorToDevice which properly sets the polling interval.
                }

                try {
                    $devResult = Add-WUGDeviceTemplate @splat

                    # Detect error arrays: Add-WUGDeviceTemplate returns $result.data.errors
                    # (array of objects with .templateId/.messages) on failure, or
                    # $result.data (object with .idMap/.errors/.operations/.successful) on success.
                    $isErrorResult = $false
                    if ($devResult -is [array]) {
                        # Error array returned — each element has .templateId and .messages
                        $isErrorResult = $true
                    } elseif ($devResult -and $devResult.PSObject.Properties['messages']) {
                        # Single error object
                        $isErrorResult = $true
                    }

                    if ($devResult -and -not $isErrorResult) {
                        # Extract device ID from result
                        $newDeviceId = $null
                        if ($devResult.idMap) {
                            $newDeviceId = ($devResult.idMap | Select-Object -First 1).resultId
                        } elseif ($devResult.PSObject.Properties['resultId']) {
                            $newDeviceId = $devResult.resultId
                        }
                        if ($newDeviceId) {
                            $wugDeviceMap[$key] = $newDeviceId

                            # Assign perf monitors separately with 60-min interval
                            if ($perfNames.Count -gt 0) {
                                $perfMonIds = @()
                                foreach ($pn in $perfNames) {
                                    if ($existingPerfNames.ContainsKey($pn)) {
                                        $perfMonIds += [int]$existingPerfNames[$pn]
                                    }
                                }
                                if ($perfMonIds.Count -gt 0) {
                                    try {
                                        Add-WUGPerformanceMonitorToDevice -DeviceId $newDeviceId -MonitorId $perfMonIds -PollingIntervalMinutes 60 -ErrorAction Stop
                                    }
                                    catch {
                                        Write-Verbose "Perf monitor assign error for new device $newDeviceId`: $_"
                                    }
                                }
                            }

                            $stats.DevicesCreated++
                            if (-not $dev.IP) { $stats.CloudDevices++ }
                            Write-Verbose "Created device '$displayName' (ID: $newDeviceId)"
                        } else {
                            Write-Warning "Device '$displayName' — API returned success but no device ID."
                        }
                    } else {
                        $errMsgs = @()
                        if ($devResult -is [array]) {
                            foreach ($e in $devResult) {
                                if ($e.PSObject.Properties['messages']) { $errMsgs += ($e.messages -join '; ') }
                            }
                        } elseif ($devResult -and $devResult.PSObject.Properties['messages']) {
                            $errMsgs += ($devResult.messages -join '; ')
                        }
                        $errText = if ($errMsgs.Count -gt 0) { $errMsgs -join ' | ' } else { 'Unknown error (no details returned)' }
                        Write-Warning "Failed to create device '$displayName': $errText"
                    }
                }
                catch {
                    Write-Warning "Error creating device '$displayName': $_"
                }
            }

            Write-Progress -Activity 'Creating devices' -Completed
            Write-Host "    Devices: $($stats.DevicesCreated) created ($($stats.CloudDevices) cloud)" -ForegroundColor Green
        }

        # ---- 2e: Handle existing devices (credential + monitor assignment) -----
        if ($existingDevices.Count -gt 0) {
            Write-Host "  Updating $($existingDevices.Count) existing devices (credentials + monitors)..." -ForegroundColor Cyan
            $existIdx = 0
            foreach ($key in $existingDevices.Keys) {
                $existIdx++
                $deviceId = [int]$existingDevices[$key]
                $dev = $devicePlan[$key]

                Write-Progress -Activity 'Updating existing devices' `
                    -Status "$existIdx / $($existingDevices.Count) - $($dev.Name)" `
                    -PercentComplete ([Math]::Round(($existIdx / $existingDevices.Count) * 100))

                # Assign credentials
                if ($wugAzCredId) {
                    try {
                        $null = Set-WUGDeviceCredential -DeviceId $deviceId -CredentialId $wugAzCredId -Assign
                        $stats.CredsAssigned++
                    }
                    catch {
                        if ($_.Exception.Message -notmatch 'already|assigned|exists|duplicate') {
                            Write-Verbose "Azure credential assign error for device $deviceId`: $_"
                        }
                    }
                }
                if ($wugRestCredId) {
                    try {
                        $null = Set-WUGDeviceCredential -DeviceId $deviceId -CredentialId $wugRestCredId -Assign
                    }
                    catch {
                        if ($_.Exception.Message -notmatch 'already|assigned|exists|duplicate') {
                            Write-Verbose "REST API credential assign error for device $deviceId`: $_"
                        }
                    }
                }

                # Assign only missing active monitors.
                $actMonitorIds = @()
                foreach ($actItem in @($dev.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' })) {
                    if ($actItem.Name -and $existingActiveNames.ContainsKey($actItem.Name)) {
                        $actMonitorIds += $existingActiveNames[$actItem.Name]
                    }
                }
                if ($actMonitorIds.Count -gt 0) {
                    $null = Sync-WUGDiscoveryMonitorAssignments -DeviceId $deviceId -Type active -MonitorId $actMonitorIds
                }

                # Assign only missing performance monitors.
                $perfMonitorIds = @()
                foreach ($perfItem in @($dev.Items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' })) {
                    if ($perfItem.Name -and $existingPerfNames.ContainsKey($perfItem.Name)) {
                        $perfMonitorIds += [int]$existingPerfNames[$perfItem.Name]
                    }
                }
                # Cap performance monitors per device if limit is set
                if ($MaxPerformanceMonitorsPerDevice -gt 0 -and $perfMonitorIds.Count -gt $MaxPerformanceMonitorsPerDevice) {
                    Write-Verbose "Capping perf monitors for existing device $deviceId`: $($perfMonitorIds.Count) -> $MaxPerformanceMonitorsPerDevice"
                    $perfMonitorIds = $perfMonitorIds | Select-Object -First $MaxPerformanceMonitorsPerDevice
                }
                if ($perfMonitorIds.Count -gt 0) {
                    $null = Sync-WUGDiscoveryMonitorAssignments -DeviceId $deviceId -Type performance -MonitorId $perfMonitorIds -PerfPollingIntervalMinutes 60
                }
            }
            Write-Progress -Activity 'Updating existing devices' -Completed
        }

        Write-Host ""
        Write-Host "=== WUG Push Complete ===" -ForegroundColor Green
        Write-Host "  Devices: $($stats.DevicesCreated) created ($($stats.CloudDevices) cloud), $($stats.DevicesFound) existing" -ForegroundColor White
        Write-Host "  Azure credential:             $(if ($wugAzCredId) { $wugAzCredId } else { 'FAILED' })" -ForegroundColor $(if ($wugAzCredId) { 'White' } else { 'Red' })
        Write-Host "  REST API credential:          $(if ($wugRestCredId) { $wugRestCredId } else { 'FAILED' })" -ForegroundColor $(if ($wugRestCredId) { 'White' } else { 'Red' })
        Write-Host "  Credentials assigned:         $($stats.CredsAssigned) (existing devices)" -ForegroundColor White
        Write-Host "  Health monitors created:      $($stats.HealthCreated)" -ForegroundColor White
        Write-Host "  Health monitors skipped:      $($stats.HealthSkipped) (already exist)" -ForegroundColor White
        if ($stats.HealthFailed -gt 0) {
            Write-Host "  Health monitors failed:       $($stats.HealthFailed)" -ForegroundColor Red
        }
        Write-Host "  Performance monitors created: $($stats.PerfCreated)" -ForegroundColor White
        Write-Host "  Performance monitors skipped: $($stats.PerfSkipped) (already exist)" -ForegroundColor White
        if ($stats.PerfFailed -gt 0) {
            Write-Host "  Performance monitors failed:  $($stats.PerfFailed)" -ForegroundColor Red
        }
        Write-Host ""
        Write-Host "Done! Azure cloud resources and monitors pushed to WhatsUp Gold." -ForegroundColor Green
        Write-Host "  Each resource has Azure + REST API credentials, REST API health monitor, and REST API performance monitors." -ForegroundColor DarkGray
    }
    '2' {
        $jsonPath = Join-Path $OutputDir 'azure-discovery-plan.json'
        $plan | Export-DiscoveryPlan -Format JSON -Path $jsonPath -IncludeParams
        Write-Host "Exported to: $jsonPath" -ForegroundColor Green
    }
    '3' {
        $csvPath = Join-Path $OutputDir 'azure-discovery-plan.csv'
        $plan | Export-DiscoveryPlan -Format CSV -Path $csvPath
        Write-Host "Exported to: $csvPath" -ForegroundColor Green
    }
    '4' {
        $plan | Export-DiscoveryPlan -Format Table
    }
    '5' {
        # ----------------------------------------------------------------
        # Generate Azure HTML Dashboard from plan data (no re-fetch)
        # ----------------------------------------------------------------
        Write-Host ""
        Write-Host "Building dashboard from discovery data..." -ForegroundColor Cyan

        $dashboardRows = @()
        foreach ($key in $devicePlan.Keys) {
            $dp = $devicePlan[$key]
            $a  = $dp.Attrs

            # Build CloudResourceID for display
            $cloudResId = if ($a['SYS:CloudResourceID']) { $a['SYS:CloudResourceID'] } else { '' }
            $azureResId = if ($a['SYS:AzureResourceID']) { $a['SYS:AzureResourceID'] } else { '' }

            $dashboardRows += [PSCustomObject]@{
                ResourceName      = $dp.Name
                ResourceType      = $dp.Type
                ProvisioningState = if ($dp.State) { $dp.State } else { 'N/A' }
                HealthProperty    = if ($a['Azure.HealthProperty']) { $a['Azure.HealthProperty'] } else { 'provisioningState' }
                IPAddress         = if ($dp.IP) { $dp.IP } else { '0.0.0.0' }
                Location          = $dp.Location
                Subscription      = $dp.Sub
                ResourceGroup     = $dp.RG
                Kind              = if ($a['Azure.Kind']) { $a['Azure.Kind'] } else { 'N/A' }
                Sku               = if ($a['Azure.Sku']) { $a['Azure.Sku'] } else { 'N/A' }
                MetricCount       = if ($a['Azure.MetricCount']) { $a['Azure.MetricCount'] } else { '0' }
                Tags              = if ($a['Azure.Tags']) { $a['Azure.Tags'] } else { '' }
                CloudResourceID   = $cloudResId
                AzureResourceID   = $azureResId
            }
        }

        if ($dashboardRows.Count -eq 0) {
            Write-Warning "No data to generate dashboard."
        }
        else {
            $dashReportTitle = "Azure Dashboard"
            $dashTempPath = Join-Path $OutputDir 'Azure-Dashboard.html'

            $null = Export-AzureDiscoveryDashboardHtml `
                -DashboardData $dashboardRows `
                -OutputPath $dashTempPath `
                -ReportTitle $dashReportTitle

            Write-Host ""
            Write-Host "Dashboard generated: $dashTempPath" -ForegroundColor Green
            $dSucceeded = @($dashboardRows | Where-Object { $_.ProvisioningState -in 'Succeeded','Running','Available','Ready','Enabled','Active','True','Published' }).Count
            $dOther     = $dashboardRows.Count - $dSucceeded
            Write-Host "  Resources: $($dashboardRows.Count)  |  Succeeded: $dSucceeded  |  Other: $dOther" -ForegroundColor White

            $nmConsolePaths = @(
                "${env:ProgramFiles(x86)}\Ipswitch\WhatsUp\Html\NmConsole"
                "${env:ProgramFiles}\Ipswitch\WhatsUp\Html\NmConsole"
            )
            $nmConsolePath = if (-not $SkipDashboardDeployment) { $nmConsolePaths | Where-Object { Test-Path $_ } | Select-Object -First 1 }
            if ($nmConsolePath) {
                $wugDashDir = Join-Path $nmConsolePath 'dashboards'
                if (-not (Test-Path $wugDashDir)) { New-Item -ItemType Directory -Path $wugDashDir -Force | Out-Null }
                $wugDashPath = Join-Path $wugDashDir 'Azure-Dashboard.html'
                try {
                    Copy-Item -Path $dashTempPath -Destination $wugDashPath -Force
                    Write-Host "Copied to WUG: $wugDashPath" -ForegroundColor Green
                    Write-Host "  Access via WUG web UI: /NmConsole/dashboards/Azure-Dashboard.html" -ForegroundColor Cyan
                }
                catch {
                    Write-Warning "Could not copy to NmConsole (run as admin?): $_"
                    Write-Host "  Manual copy: Copy-Item '$dashTempPath' '$wugDashPath'" -ForegroundColor Yellow
                }
                Deploy-DashboardWebConfig -Path $wugDashDir
            }
            elseif (-not $SkipDashboardDeployment) {
                Write-Host ""
                Write-Host "WUG NmConsole directory not found locally." -ForegroundColor Yellow
                Write-Host "Copy the file to your WUG server:" -ForegroundColor Yellow
                Write-Host "  Copy-Item '$dashTempPath' '<WUG_Install>\Html\NmConsole\dashboards\Azure-Dashboard.html'" -ForegroundColor Cyan
            }
        }
    }
    '7' {
        if (-not $wugConnected) {
            if ($WUGCredential) {
                Connect-WUGServer -serverUri $WUGServer -Credential $WUGCredential -IgnoreSSLErrors -ErrorAction Stop
            }
            else {
                Connect-WUGServer -AutoConnect -IgnoreSSLErrors -ErrorAction Stop
            }
        }
        Invoke-AzureTemporaryCredentialTest -TenantId $azTenantId -ClientId $azAppId -ClientSecret $plainAzSecret -ErrorAction Stop
        Write-Host 'Azure temporary credential was verified and removed.' -ForegroundColor Green
    }
    '8' {
        # ----------------------------------------------------------------
        # Generate Validated Azure Metrics HTML Dashboard
        # ----------------------------------------------------------------
        Write-Host ""
        Write-Host "Building validated metrics dashboard..." -ForegroundColor Cyan

        $metricsRows = @()
        foreach ($key in $devicePlan.Keys) {
            $dp = $devicePlan[$key]
            $perfItems = @($dp.Items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' })
            foreach ($pi in $perfItems) {
                $mp = $pi.MonitorParams
                $rawVal = $mp['LastValue']
                $fmtVal = if ($null -ne $rawVal -and $rawVal -ne 'N/A') {
                    try { [math]::Round([double]$rawVal, 4) } catch { "$rawVal" }
                } else { 'N/A' }
                $metricsRows += [PSCustomObject]@{
                    Resource        = $dp.Name
                    ResourceType    = $dp.Type
                    Location        = $dp.Location
                    MetricName      = if ($mp['_MetricName']) { $mp['_MetricName'] } else { 'N/A' }
                    LastValue       = $fmtVal
                    Unit            = if ($mp['MetricUnit']) { $mp['MetricUnit'] } else { '' }
                    Aggregation     = if ($mp['_Aggregation']) { $mp['_Aggregation'] } else { 'N/A' }
                    JsonPath        = if ($mp['RestApiJsonPath']) { $mp['RestApiJsonPath'] } else { '' }
                    LastSeen        = if ($mp['LastTimestamp']) { $mp['LastTimestamp'] } else { '' }
                    Subscription    = $dp.Sub
                    ResourceGroup   = $dp.RG
                    MonitorName     = $pi.Name
                }
            }
        }

        if ($metricsRows.Count -eq 0) {
            Write-Warning "No validated metric monitors found in the discovery plan."
        }
        else {
            $metricsDashPath = Join-Path $OutputDir 'Azure-Metrics-Dashboard.html'
            $metricsTitle = "Azure Validated Metrics Dashboard"

            $null = Export-AzureDiscoveryDashboardHtml `
                -DashboardData $metricsRows `
                -OutputPath $metricsDashPath `
                -ReportTitle $metricsTitle

            Write-Host ""
            Write-Host "Metrics dashboard generated: $metricsDashPath" -ForegroundColor Green

            $uniqueResources = @($metricsRows | ForEach-Object { $_.Resource } | Select-Object -Unique).Count
            $uniqueMetrics   = @($metricsRows | ForEach-Object { $_.MetricName } | Select-Object -Unique).Count
            Write-Host "  Resources: $uniqueResources  |  Unique Metrics: $uniqueMetrics  |  Total Monitors: $($metricsRows.Count)" -ForegroundColor White

            # Group by resource type for quick summary
            $byType = $metricsRows | Group-Object ResourceType | Sort-Object Count -Descending
            foreach ($g in $byType) {
                $typeMetrics = @($g.Group | ForEach-Object { $_.MetricName } | Select-Object -Unique).Count
                Write-Host "    $($g.Name): $($g.Count) monitors ($typeMetrics unique metrics)" -ForegroundColor DarkGray
            }

            $nmConsolePaths = @(
                "${env:ProgramFiles(x86)}\Ipswitch\WhatsUp\Html\NmConsole"
                "${env:ProgramFiles}\Ipswitch\WhatsUp\Html\NmConsole"
            )
            $nmConsolePath = if (-not $SkipDashboardDeployment) { $nmConsolePaths | Where-Object { Test-Path $_ } | Select-Object -First 1 }
            if ($nmConsolePath) {
                $wugDashDir = Join-Path $nmConsolePath 'dashboards'
                if (-not (Test-Path $wugDashDir)) { New-Item -ItemType Directory -Path $wugDashDir -Force | Out-Null }
                $wugMetricsPath = Join-Path $wugDashDir 'Azure-Metrics-Dashboard.html'
                try {
                    Copy-Item -Path $metricsDashPath -Destination $wugMetricsPath -Force
                    Write-Host "Copied to WUG: $wugMetricsPath" -ForegroundColor Green
                    Write-Host "  Access via WUG web UI: /NmConsole/dashboards/Azure-Metrics-Dashboard.html" -ForegroundColor Cyan
                }
                catch {
                    Write-Warning "Could not copy to NmConsole (run as admin?): $_"
                    Write-Host "  Manual copy: Copy-Item '$metricsDashPath' '$wugMetricsPath'" -ForegroundColor Yellow
                }
                Deploy-DashboardWebConfig -Path $wugDashDir
            }
        }
    }
    default {
        Write-Host "No action taken." -ForegroundColor Gray
    }
}
} # end foreach actionsToRun

Write-Host ""
Write-Host "Re-run anytime to discover new Azure resources." -ForegroundColor Cyan
# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBlDkzSwzZRF5dR
# IDerj49hMjoIalBYzME4ZNwKlQJ4t6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBN
# 9A8xlxLQAEXaabPcmxFWvFE/wARSKxBnJeyWkZSS3zANBgkqhkiG9w0BAQEFAASC
# AgBqoqLw0aV1v4cJT4MRRfKIjbiKJ82+zYtCaX335ERuAZdxIzMrxKC5gC+spGp/
# lXbA8J+vSB0L5kACmmcJJh9g9lPbntYFJEfFQIQ2l+PUPa4QFCGGJFp7Ye+8me3d
# lxdjqnTUNXoSSLqGh1+Wq64WN3x+4vnF9Y/YrvzSpG3ggb3ggTDa+Pa7l7YkEaaJ
# SPlZ3yB1lntSqi2SZwhbePvYAVzQurBqEKf9KE2PZHQ5CWmqNFub3ddXKEyPVUQA
# /TS4MMcoSXEKdIauC8H3S4J4Mu3Wn5BooI8BbSydunDTUgduIa1W15DtdllkvQvj
# dFmUhTvE4pY3oV+Kb4hZLg5VkLKksVkrvGMdXNKdFRdCToNLYvWHGhpOSVlAZHVZ
# VzEXdeZ1vSOuvCWTo9vCMJjX+GIpFVpLny0ruVpl6iY2dwHdT+e41aceR1JSd5ft
# ta6CQHVofO3987METY65eY6MjSkxWbZ8SVFMM0Cl4mi8XzyxwdH7vxgsLNlS3xan
# mHc34s6oqtigQ1+hszmXXOuyZC3J1likKSAUwT8GgLMEG3tijHcwTUY8myRuSFnQ
# LA50s2CwrAbz1xYFvCwcq+lUjiXdjQTKMBOTiWOj2BKxoKHs6XkxEkdH6r6GNWO/
# hROxWc2ujE3jUxwC6ITriRI7lrf1G8dNxEjqMzAhq8p2kKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTExNjUyNTRaMC8GCSqGSIb3DQEJBDEiBCB1WBINUaB8
# gZ2XieGmCXdd391e/fs+bx+ZxBZgb4R/DjANBgkqhkiG9w0BAQEFAASCAgCScYDN
# hze2lJ+lEmIbfMRXIG1OtpMMWVKATBMjuKKdNfS0AiW91OAQFQc54CRGWJqYL1Rd
# vPhXWBZnsIIv64lEvo3mD1CiBz7BtrkMh5E9enPdeUmtx2okuHWww/L0XPrOHJrP
# qFuC+EiyaJ3RmAcucd73PKK+25x3Emx8+5210FHaRRYF8ROgwtKyNAQQSO2ZIacs
# 5MsUcK+lyxwY+1NrfDiQxnAN3jG+6yzIp7urp4SwwOTeyZ+NvkV0njMjwGj/RsQM
# tn/4nxuATtEnMu2jIwgNUFEol8GJyeknDv6E16WPskRF2W3paERNBSu3q5kKY/LI
# hGe3wzCWOw2m6R/D+BTsGVMP3KwlP+ddYovOWa3XyFEpIDFLB3KxBYDBIjKiQuNi
# Ky0b6mFG6b1QxviQ4jysT7cbw4wN8T7w4TJRY4lwFomeqA3NbWAQkRfZvqanyi41
# vZzKmsBPdM8jSVtCnnVkGg/xUCuhTTmwOW5AWB3/F6Ia0p99w4tgq87TjzTezQ7w
# W08RdJ1aHmru+CCkl6xj1upI9/34bBFJ24SZpsbIyxtT12yJ9kvk4g+4Gh+R5SA9
# 8Bo8RxlHAfJpLrHQiZHhClhRv+fYGuxCIDtX5nRy2JafnPQO6U9GYr4BOrndxi6u
# 3MZ8nveJfdFiDHrUM8MmQraKVTTfbDWqBhVX+Q==
# SIG # End signature block
