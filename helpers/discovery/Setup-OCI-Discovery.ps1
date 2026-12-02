<#
.SYNOPSIS
    OCI Discovery -- Discover Oracle Cloud compute, databases, and load balancers,
    then optionally push to WhatsUp Gold.

.DESCRIPTION
    Script that discovers Oracle Cloud Infrastructure resources via
    the OCI.PSModules, then lets you choose what to do with the results:

      [1] Push devices to WhatsUp Gold (Ping monitors for public IPs)
      [2] Export discovery plan to JSON
      [3] Export discovery plan to CSV
      [4] Show full plan table in console
      [5] Generate HTML dashboard with metric snapshots
      [6] Exit
      [7] Dashboard + Push to WUG

    Monitor Strategy (Option B -- built-in WUG monitors):
      OCI REST APIs require HTTP Signature authentication which WUG cannot
      perform natively. Instead, this script uses built-in WUG Ping monitors
      for resources with public IPs. Resources without public IPs are included
      as inventory items in the dashboard only.

    Architecture (when pushed to WUG):
      [OCI Compute device in WUG]
          '-- Ping monitor (default, auto-added by WUG)
      [OCI Load Balancer device in WUG]
          '-- Ping monitor (default, auto-added by WUG)
      Resources without public IPs:
          '-- Dashboard inventory only (no WUG device created)

    OCI Monitoring metrics (CPU, memory, disk, network) are queried via
    OCI.PSModules during discovery and stored as device attributes for
    dashboard display. The OCI CLI is optional for metrics enrichment.

    Uses the OCI.Config vault entry when available. Explicit parameters take
    precedence; otherwise it falls back to the default OCI config file and profile.

    Prerequisites:
      1. OCI.PSModules installed (Install-Module OCI.PSModules)
      2. OCI config file (~/.oci/config) with valid API key
      3. Appropriate IAM policies for read access

.PARAMETER TenancyId
    OCI tenancy OCID. Required for non-interactive mode.

.PARAMETER ConfigFile
    Path to OCI config file. Defaults to OCI.Config in the vault, then ~/.oci/config.

.PARAMETER Profile
    OCI config profile name. Defaults to OCI.Config in the vault, then DEFAULT.

.PARAMETER Region
    Override OCI region for discovery, or use 'all' to scan subscribed regions.

.PARAMETER Action
    What to do with discovery results. When specified, skips the interactive menu.
    Valid values: PushToWUG, ExportJSON, ExportCSV, ShowTable, None.

.PARAMETER WUGServer
    WhatsUp Gold server address. Default: 192.168.74.74.

.PARAMETER WUGCredential
    PSCredential for WhatsUp Gold admin login (non-interactive WUG push).

.PARAMETER SkipDashboardDeployment
    Do not copy the generated dashboard to a local WUG installation.

.PARAMETER PlanOutputPath
    Write a redacted native discovery plan to this path.

.PARAMETER RequireCompletePush
    Require a verified complete push. Strict mode is blocked because discovery does
    not prove all-region or permission coverage.

.PARAMETER NonInteractive
    Suppress all prompts. Uses cached vault credentials and parameter defaults.

.NOTES
    OCI.PSModules handles API request signing via config file for discovery.
    WUG monitors use built-in Ping (no cloud auth needed).
    OCI metrics are captured as point-in-time snapshots during discovery
    and displayed in the dashboard.

.EXAMPLE
    .\Setup-OCI-Discovery.ps1
    # Interactive mode.

.EXAMPLE
    .\Setup-OCI-Discovery.ps1 -TenancyId 'ocid1.tenancy.oc1..aaaaaa' -Action PushToWUG -NonInteractive
    # Scheduled mode.

.EXAMPLE
    .\Setup-OCI-Discovery.ps1 -TenancyId 'ocid1.tenancy.oc1..aaa' -Region 'us-ashburn-1' -Action ExportJSON
    # Discover in specific region and export.
#>
[CmdletBinding()]
param(
    [Alias('Target')]
    [string]$TenancyId,

    [string]$ConfigFile,

    [string]$Profile = 'DEFAULT',

    [string]$Region,

    [ValidateSet('PushToWUG', 'ExportJSON', 'ExportCSV', 'ShowTable', 'Dashboard', 'DashboardAndPush', 'None')]
    [string]$Action,

    [string]$WUGServer = '192.168.74.74',

    [PSCredential]$WUGCredential,

    [string]$OutputPath,

    [string]$PlanOutputPath,

    [switch]$SkipDashboardDeployment,

    [switch]$RequireCompletePush,

    # --- Opt-in cost, quota and waste analysis -------------------------------
    [switch]$IncludeCostAndQuota,

    [hashtable]$UnitPrice,

    [string]$CostReportPath,

    [switch]$NonInteractive
)

if ($RequireCompletePush) {
    throw 'OCI complete runner push is not supported: discovery covers only the configured/default region and complete regional and permission coverage is not proven. No WUG changes were made.'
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
. (Join-Path $scriptDir 'DiscoveryProvider-OCI.ps1')

# Load dynamic dashboard generator
$dynDashPath = Join-Path (Split-Path $scriptDir -Parent) 'reports\Export-DynamicDashboardHtml.ps1'
if (Test-Path $dynDashPath) { . $dynDashPath }

# ==============================================================================
# STEP 1: Gather target info
# ==============================================================================
Write-Host "=== OCI Discovery ===" -ForegroundColor Cyan
Write-Host ""

if (-not $ConfigFile) {
    $vaultConfig = Resolve-DiscoveryCredential -Name 'OCI.Config' -CredType OCIConfig -NonInteractive -AutoUse
    if ($vaultConfig) {
        $ConfigFile = $vaultConfig.ConfigFile
        if (-not $PSBoundParameters.ContainsKey('Profile') -and $vaultConfig.Profile) { $Profile = $vaultConfig.Profile }
        if (-not $TenancyId -and $Profile -eq $vaultConfig.Profile) {
            $TenancyId = $vaultConfig.TenancyId
            $tenancyFromVault = [bool]$TenancyId
        }
    }
}

# Resolve config file
if (-not $ConfigFile) {
    $defaultConfig = Join-Path $env:USERPROFILE '.oci\config'
    if ($NonInteractive) {
        $ConfigFile = $defaultConfig
    }
    else {
        $cfgInput = Read-Host -Prompt "OCI config file [default: $defaultConfig]"
        $ConfigFile = if ([string]::IsNullOrWhiteSpace($cfgInput)) { $defaultConfig } else { $cfgInput.Trim() }
    }
}

if (-not (Test-Path $ConfigFile)) {
    Write-Error "OCI config file not found: $ConfigFile"
    return
}

# Resolve profile
if (-not $PSBoundParameters.ContainsKey('Profile') -and -not $NonInteractive) {
    $profInput = Read-Host -Prompt "OCI profile [default: $Profile]"
    if (-not [string]::IsNullOrWhiteSpace($profInput)) { $Profile = $profInput.Trim() }
}

if ($tenancyFromVault) {
    try { $profileTenancy = Get-OCITenancyFromConfig -Path $ConfigFile -ProfileName $Profile }
    catch { throw "Cannot resolve tenancy from OCI profile '${Profile}': $($_.Exception.Message)" }
    if ($profileTenancy -and $profileTenancy -ne $TenancyId) {
        throw "The OCI.Config vault tenancy does not match profile '$Profile'. Update the vault entry or specify the intended tenancy."
    }
}

# Resolve tenancy ID
if (-not $TenancyId) {
    try { $defaultTenancy = Get-OCITenancyFromConfig -Path $ConfigFile -ProfileName $Profile }
    catch { throw "Cannot resolve tenancy from OCI profile '${Profile}': $($_.Exception.Message)" }
    if ($NonInteractive) {
        $TenancyId = $defaultTenancy
        if (-not $TenancyId) { Write-Error 'No tenancy ID specified. Pass -TenancyId parameter.'; return }
    }
    else {
        $tenancyPrompt = if ($defaultTenancy) { "Tenancy OCID [default: $defaultTenancy]" } else { "Tenancy OCID" }
        $tenancyInput = Read-Host -Prompt $tenancyPrompt
        $TenancyId = if ([string]::IsNullOrWhiteSpace($tenancyInput) -and $defaultTenancy) { $defaultTenancy } else { $tenancyInput.Trim() }
    }
}

if (-not $TenancyId) { Write-Error 'No tenancy OCID provided.'; return }
Write-Host "Tenancy: $TenancyId" -ForegroundColor Cyan
Write-Host "Config:  $ConfigFile (profile: $Profile)" -ForegroundColor Cyan
if ($Region) { Write-Host "Region:  $Region" -ForegroundColor Cyan }
Write-Host ""

# ==============================================================================
# STEP 2: Authentication (OCI config file)
# ==============================================================================
Write-Host "Validating OCI connectivity..." -ForegroundColor Cyan
try {
    $connectSplat = @{}
    if ($ConfigFile) { $connectSplat['ConfigFile'] = $ConfigFile }
    if ($Profile -and $Profile -ne 'DEFAULT') { $connectSplat['Profile'] = $Profile }
    Connect-OCIProfile @connectSplat
    Write-Host "OCI authentication successful." -ForegroundColor Green
}
catch {
    Write-Error "OCI authentication failed: $_"
    return
}
Write-Host ""

# ==============================================================================
# STEP 3: Discover -- query OCI APIs
# ==============================================================================
Write-Host "Querying OCI tenancy..." -ForegroundColor Cyan

$ociCredential = @{
    ConfigFile = $ConfigFile
    Profile    = $Profile
    TenancyId  = $TenancyId
}
$regions = @($Region)
if ($Region -eq 'all') {
    $regionArgs = @{ TenancyId = $TenancyId; ConfigFile = $ConfigFile; Profile = $Profile }
    $regions = @(Get-OCISubscribedRegions @regionArgs)
}
$plan = @()
foreach ($scanRegion in $regions) {
    $regionCredential = $ociCredential.Clone()
    if ($scanRegion) { $regionCredential['Region'] = $scanRegion }
    $discoveryArgs = @{ ProviderName = 'OCI'; Target = $TenancyId; Credential = $regionCredential }
    if ($NonInteractive -or $Region -eq 'all') { $discoveryArgs.Options = @{ RequireCompleteInventory = $true } }
    $discoveryWarnings = @()
    $regionPlan = @(Invoke-Discovery @discoveryArgs -WarningVariable +discoveryWarnings)
    if (($NonInteractive -or $Region -eq 'all') -and @($discoveryWarnings | Where-Object { "$_" -like "Discovery failed for '*" }).Count -gt 0) {
        throw "OCI discovery failed in region '$scanRegion'; incomplete inventory was not exported."
    }
    $plan += $regionPlan
}

if ($PlanOutputPath) {
    $exportPlan = @()
    if ($plan) { $exportPlan = @($plan) }
    Export-DiscoveryRunnerPlan -Plan $exportPlan -Path $PlanOutputPath -ErrorAction Stop
}

if (-not $plan -or $plan.Count -eq 0) {
    Write-Warning "No cloud resources discovered in tenancy."
    $plan = @()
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
        Write-Host "Analyzing OCI cost, quota and waste..." -ForegroundColor Cyan

        $compartments = @($plan | ForEach-Object { $_.Attributes['OCI.CompartmentId'] } | Where-Object { $_ } | Sort-Object -Unique)
        if ($compartments.Count -eq 0 -and $TenancyId) { $compartments = @($TenancyId) }

        foreach ($compartmentId in $compartments) {
            foreach ($scanRegion in $regions) {
            Write-Host "  Compartment $compartmentId..." -ForegroundColor DarkGray
            try {
                $costSplat = @{ CompartmentId = $compartmentId; CompartmentName = $compartmentId; Region = $scanRegion; ConfigFile = $ConfigFile; Profile = $Profile }
                if ($UnitPrice) { $costSplat['UnitPrice'] = $UnitPrice }
                $costFindings += @(Get-OCICostQuotaFinding @costSplat)
            }
            catch {
                Write-Warning "  Cost analysis failed for ${compartmentId}: $($_.Exception.Message)"
            }
            }
        }

        if ($costFindings.Count -gt 0) {
            Get-CloudCostSummary -Finding $costFindings | Format-Table -AutoSize | Out-String -Width 160 | Write-Host
            $costFindings | Where-Object { $_.Status -eq 'Fail' -or $_.Status -eq 'Warn' } |
                Select-Object Category, Check, Status, Value, Resource |
                Format-Table -AutoSize | Out-String -Width 160 | Write-Host

            if (-not $CostReportPath) { $CostReportPath = Join-Path $OutputDir 'OCI-Cost-Quota.html' }
            try {
                Export-CloudCostDashboard -Finding $costFindings -OutputPath $CostReportPath -ReportTitle 'OCI Cost and Quota' | Out-Null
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
    $devType = $item.Attributes['OCI.DeviceType']
    $name = $item.Attributes['ComputedDisplayName']
    $ip   = $item.Attributes['OCI.IPAddress']
    switch ($devType) {
        'Compute'      { $key = "compute:$($item.Attributes['OCI.InstanceId'])" }
        'DBSystem'     { $key = "db:$($item.Attributes['OCI.DBSystemId'])" }
        'AutonomousDB' { $key = "adb:$($item.Attributes['OCI.AutonomousDbId'])" }
        'LoadBalancer'  { $key = "lb:$($item.Attributes['OCI.LoadBalancerId'])" }
        default { continue }
    }
    if (-not $devicePlan.Contains($key)) {
        $devicePlan[$key] = @{
            Name  = $name
            IP    = $ip
            Type  = $devType
            Attrs = $item.Attributes
            Items = [System.Collections.ArrayList]@()
        }
    }
    [void]$devicePlan[$key].Items.Add($item)
}

$computeDevices = @($devicePlan.Values | Where-Object { $_.Type -eq 'Compute' })
$dbDevices      = @($devicePlan.Values | Where-Object { $_.Type -eq 'DBSystem' })
$adbDevices     = @($devicePlan.Values | Where-Object { $_.Type -eq 'AutonomousDB' })
$lbDevices      = @($devicePlan.Values | Where-Object { $_.Type -eq 'LoadBalancer' })

# Separate monitorable items from inventory-only
$monitorableItems = @($plan | Where-Object { -not $_.MonitorParams._InventoryOnly })
$inventoryItems   = @($plan | Where-Object { $_.MonitorParams._InventoryOnly })
$activeTemplates  = @($monitorableItems | Where-Object { $_.ItemType -eq 'ActiveMonitor' } | Select-Object -ExpandProperty Name -Unique)

Write-Host ""
Write-Host "Discovery complete!" -ForegroundColor Green
Write-Host "  Compute Instances:      $($computeDevices.Count)" -ForegroundColor White
Write-Host "  DB Systems:             $($dbDevices.Count)" -ForegroundColor White
Write-Host "  Autonomous Databases:   $($adbDevices.Count)" -ForegroundColor White
Write-Host "  Load Balancers:         $($lbDevices.Count)" -ForegroundColor White
Write-Host "  Monitorable items:         $($monitorableItems.Count)  (Ping/TCP)" -ForegroundColor White
Write-Host "  Inventory-only items:      $($inventoryItems.Count)  (no public IP)" -ForegroundColor White
Write-Host "  Total plan items:          $($plan.Count)" -ForegroundColor White
Write-Host ""

if ($activeTemplates.Count -gt 0) {
    Write-Host "Monitor templates:" -ForegroundColor Cyan
    foreach ($t in $activeTemplates) { Write-Host "  [Active] $t" -ForegroundColor White }
    Write-Host ""
}

$devicePlan.Values | Sort-Object @{E={$_.Type}}, @{E={$_.Name}} |
    ForEach-Object {
        $monCount = @($_.Items | Where-Object { -not $_.MonitorParams._InventoryOnly }).Count
        $invCount = @($_.Items | Where-Object { $_.MonitorParams._InventoryOnly }).Count
        [PSCustomObject]@{
            Device    = $_.Name
            Type      = $_.Type
            IP        = if ($_.IP) { $_.IP } else { '(no public IP)' }
            Monitors  = $monCount
            Inventory = if ($invCount -gt 0) { 'yes' } else { '' }
        }
    } |
    Format-Table -AutoSize

# ==============================================================================
# STEP 5: Export or push to WUG
# ==============================================================================
$choice = $null
if ($Action) {
    switch ($Action) {
        'PushToWUG'        { $choice = '1' }
        'ExportJSON'       { $choice = '2' }
        'ExportCSV'        { $choice = '3' }
        'ShowTable'        { $choice = '4' }
        'Dashboard'        { $choice = '5' }
        'None'             { $choice = '6' }
        'DashboardAndPush' { $choice = '7' }
    }
}

if (-not $choice -and $NonInteractive) { $choice = '5' }

if (-not $choice) {
    Write-Host "What would you like to do?" -ForegroundColor Cyan
    Write-Host "  [1] Push monitors to WhatsUp Gold"
    Write-Host "  [2] Export plan to JSON file"
    Write-Host "  [3] Export plan to CSV file"
    Write-Host "  [4] Show full plan table"
    Write-Host "  [5] Generate HTML dashboard"
    Write-Host "  [6] Exit (do nothing)"
    Write-Host "  [7] Dashboard + Push to WUG"
    Write-Host ""
    $choice = Read-Host -Prompt "Choice [1-7]"
}

# Handle DashboardAndPush: run Dashboard then PushToWUG sequentially
if ($choice -eq '7') {
    $actionsToRun = @('5', '1')
} else {
    $actionsToRun = @($choice)
}

foreach ($currentChoice in $actionsToRun) {
switch ($currentChoice) {
    '1' {
        # --- Push to WUG (Ping/TCP monitors -- no REST API credential needed) ---
        Write-Host "Loading WhatsUpGoldPS module..." -ForegroundColor Cyan
        try {
            $repoRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
            $repoPsd1 = Join-Path $repoRoot 'WhatsUpGoldPS.psd1'
            if (Test-Path $repoPsd1) { Import-Module $repoPsd1 -Force -ErrorAction Stop }
            else { Import-Module WhatsUpGoldPS -ErrorAction Stop }
        }
        catch { Write-Error "Could not load WhatsUpGoldPS module: $_"; return }
        # Dot-source internal helper so scripts can call Get-WUGAPIResponse directly
        $apiResponsePath = Join-Path $PSScriptRoot '..\..\functions\Get-WUGAPIResponse.ps1'
        if (Test-Path $apiResponsePath) { . $apiResponsePath }

        if ($WUGCredential) {
            Connect-WUGServer -serverUri $WUGServer -Credential $WUGCredential -IgnoreSSLErrors
        }
        else {
            Connect-WUGServer -AutoConnect -IgnoreSSLErrors
        }

        $stats = @{ DevicesCreated = 0; DevicesFound = 0; DevicesSkipped = 0; MonitorsAssigned = 0 }
        $wugDeviceMap = @{}
        $deviceKeys = @($devicePlan.Keys | Sort-Object)

        # Filter to devices that have at least one monitorable item (has public IP)
        $monitorableDeviceKeys = @($deviceKeys | Where-Object {
            $dev = $devicePlan[$_]
            @($dev.Items | Where-Object { -not $_.MonitorParams._InventoryOnly }).Count -gt 0
        })
        $inventoryOnlyDeviceKeys = @($deviceKeys | Where-Object { $_ -notin $monitorableDeviceKeys })

        Write-Host ""
        Write-Host "  Devices with public IPs (will create in WUG): $($monitorableDeviceKeys.Count)" -ForegroundColor Cyan
        Write-Host "  Devices without public IPs (inventory only):  $($inventoryOnlyDeviceKeys.Count)" -ForegroundColor DarkGray

        # ---- 1. Check existing vs new devices ---
        Write-Host "  Checking for existing devices..." -ForegroundColor Cyan
        $existingDevices = @{}
        $newDeviceKeys = [System.Collections.Generic.List[string]]::new()

        foreach ($key in $monitorableDeviceKeys) {
            $dev = $devicePlan[$key]
            $displayName = "$($dev.Name) (OCI)"
            $deviceId = $null
            try {
                $searchResults = @(Get-WUGDevice -SearchValue $dev.Name)
                if ($searchResults.Count -gt 0) {
                    $match = $searchResults | Where-Object { $_.displayName -eq $dev.Name -or $_.displayName -eq $displayName } | Select-Object -First 1
                    if ($match) { $deviceId = $match.id }
                }
            }
            catch {
                Write-Warning "    Device lookup failed for '$($dev.Name)': $($_.Exception.Message). A duplicate may be created."
            }

            if ($deviceId) { $existingDevices[$key] = $deviceId; $wugDeviceMap[$key] = $deviceId; $stats.DevicesFound++ }
            else { $newDeviceKeys.Add($key) }
        }
        Write-Host "    Found $($stats.DevicesFound) existing, $($newDeviceKeys.Count) new" -ForegroundColor DarkGray

        # ---- 2. Create new devices with Ping active monitor (built-in) ---
        if ($newDeviceKeys.Count -gt 0) {
            Write-Host "  Creating $($newDeviceKeys.Count) devices..." -ForegroundColor Yellow
            $devIdx = 0
            foreach ($key in $newDeviceKeys) {
                $devIdx++
                $dev = $devicePlan[$key]
                $addIP = if ($dev.IP) { $dev.IP } else { '0.0.0.0' }
                $displayName = "$($dev.Name) (OCI)"

                Write-Progress -Activity 'Creating OCI devices' `
                    -Status "$devIdx / $($newDeviceKeys.Count) - $displayName" `
                    -PercentComplete ([Math]::Round(($devIdx / $newDeviceKeys.Count) * 100))

                $devAttrs = @()
                foreach ($attrName in $dev.Attrs.Keys) {
                    if ($dev.Attrs[$attrName]) { $devAttrs += @{ name = $attrName; value = "$($dev.Attrs[$attrName])" } }
                }

                # Ping is the default active monitor in WUG -- just create the device
                # with its IP address and WUG adds Ping automatically
                $splat = @{
                    displayName  = $displayName
                    DeviceAddress = $addIP
                    Hostname     = $dev.Name
                    Brand        = 'Oracle Cloud'
                    Note         = "OCI $($dev.Type) - discovered $(Get-Date -Format 'yyyy-MM-dd')"
                }
                if ($devAttrs.Count -gt 0) { $splat['Attributes'] = $devAttrs }

                try {
                    $devResult = Add-WUGDeviceTemplate @splat

                    $isErrorResult = $false
                    if ($devResult -is [array]) { $isErrorResult = $true }
                    elseif ($devResult -and $devResult.PSObject.Properties['messages']) { $isErrorResult = $true }

                    if ($devResult -and -not $isErrorResult) {
                        $newDeviceId = $null
                        if ($devResult.idMap) { $newDeviceId = ($devResult.idMap | Select-Object -First 1).resultId }
                        elseif ($devResult.PSObject.Properties['resultId']) { $newDeviceId = $devResult.resultId }
                        if ($newDeviceId) {
                            $wugDeviceMap[$key] = $newDeviceId
                            $stats.DevicesCreated++
                            Write-Verbose "Created device '$displayName' (ID: $newDeviceId)"
                        } else {
                            Write-Warning "Device '$displayName' - API returned success but no device ID."
                        }
                    } else {
                        $errMsgs = @()
                        if ($devResult -is [array]) { foreach ($e in $devResult) { if ($e.PSObject.Properties['messages']) { $errMsgs += ($e.messages -join '; ') } } }
                        elseif ($devResult -and $devResult.PSObject.Properties['messages']) { $errMsgs += ($devResult.messages -join '; ') }
                        $errText = if ($errMsgs.Count -gt 0) { $errMsgs -join ' | ' } else { 'Unknown error (no details returned)' }
                        Write-Warning "Failed to create device '$displayName': $errText"
                    }
                }
                catch { Write-Warning "Error creating device '$displayName': $_" }
            }
            Write-Progress -Activity 'Creating OCI devices' -Completed
            Write-Host "    Devices created: $($stats.DevicesCreated)" -ForegroundColor Green
        }

        # ---- 3. Update attributes on existing devices ---
        if ($existingDevices.Count -gt 0) {
            Write-Host "  Updating $($existingDevices.Count) existing device attributes..." -ForegroundColor Cyan
            foreach ($key in $existingDevices.Keys) {
                $dev = $devicePlan[$key]
                $devAttrs = @()
                foreach ($attrName in $dev.Attrs.Keys) {
                    if ($dev.Attrs[$attrName]) { $devAttrs += @{ name = $attrName; value = "$($dev.Attrs[$attrName])" } }
                }
                if ($devAttrs.Count -gt 0) {
                    try { Set-WUGDeviceAttribute -DeviceId ([int]$existingDevices[$key]) -Attributes $devAttrs -ErrorAction Stop }
                    catch { Write-Verbose "Could not update attributes for $($dev.Name): $_" }
                }
            }
        }

        # ---- Summary ---
        Write-Host ""
        Write-Host "Push complete!" -ForegroundColor Green
        Write-Host "  Devices:          $($stats.DevicesCreated) created, $($stats.DevicesFound) existing" -ForegroundColor White
        Write-Host "  Inventory-only:   $($inventoryOnlyDeviceKeys.Count) (no public IP, skipped)" -ForegroundColor White
        Write-Host ""
        Write-Host "WUG monitors: Ping (default) monitors network reachability." -ForegroundColor Cyan
        Write-Host "OCI metric snapshots are stored as device attributes for dashboard." -ForegroundColor Cyan
    }
    '2' {
        $jsonPath = Join-Path $OutputDir 'oci-discovery-plan.json'
        $plan | Export-DiscoveryPlan -Format JSON -Path $jsonPath -IncludeParams
        Write-Host "Exported to: $jsonPath" -ForegroundColor Green
    }
    '3' {
        $csvPath = Join-Path $OutputDir 'oci-discovery-plan.csv'
        $plan | Export-DiscoveryPlan -Format CSV -Path $csvPath
        Write-Host "Exported to: $csvPath" -ForegroundColor Green
    }
    '4' {
        $plan | Export-DiscoveryPlan -Format Table
    }
    '5' {
        # ----------------------------------------------------------------
        # Generate OCI HTML Dashboard from discovery data
        # ----------------------------------------------------------------
        Write-Host ""
        Write-Host "Building OCI dashboard from discovery data..." -ForegroundColor Cyan

        $dashboardRows = @()
        foreach ($key in $devicePlan.Keys) {
            $dev = $devicePlan[$key]
            $attrs = $dev.Attrs

            $row = [ordered]@{
                Device     = $dev.Name
                Type       = $dev.Type
                State      = if ($attrs['OCI.LifecycleState']) { $attrs['OCI.LifecycleState'] } else { 'Unknown' }
                IP         = if ($dev.IP) { $dev.IP } else { '(no public IP)' }
                Shape      = if ($attrs['OCI.Shape']) { $attrs['OCI.Shape'] } else { 'N/A' }
                Region     = if ($attrs['OCI.Region']) { $attrs['OCI.Region'] } else { 'default' }
                AD         = if ($attrs['OCI.AD']) { $attrs['OCI.AD'] } else { 'N/A' }
                Created    = if ($attrs['OCI.TimeCreated']) { $attrs['OCI.TimeCreated'] } else { 'N/A' }
                Monitors   = @($dev.Items | Where-Object { -not $_.MonitorParams._InventoryOnly }).Count
            }

            # Add metric snapshots if available
            foreach ($attrKey in @($attrs.Keys | Sort-Object)) {
                if ($attrKey -match '^OCI\.Metric\.(.+)$') {
                    $metricName = $Matches[1]
                    $row[$metricName] = $attrs[$attrKey]
                }
            }

            $dashboardRows += [PSCustomObject]$row
        }

        if ($dashboardRows.Count -eq 0) {
            # Generate a summary dashboard even with 0 resources
            $configRegion = 'default'
            try {
                $cfgContent = Get-Content $ConfigFile -Raw
                if ($cfgContent -match 'region\s*=\s*(\S+)') { $configRegion = $Matches[1] }
            } catch { }
            $dashboardRows = @(
                [PSCustomObject][ordered]@{
                    Device   = "(tenancy scan)"
                    Type     = 'Summary'
                    State    = 'Scanned'
                    IP       = 'N/A'
                    Shape    = 'N/A'
                    Region   = $configRegion
                    AD       = 'N/A'
                    Created  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
                    Monitors = 0
                    Compute  = "$($computeDevices.Count) instances"
                    DBSystem = "$($dbDevices.Count) DB systems"
                    ADB      = "$($adbDevices.Count) autonomous DBs"
                    LB       = "$($lbDevices.Count) load balancers"
                    Tenancy  = $TenancyId
                }
            )
            Write-Host "  No cloud resources found -- generating summary dashboard." -ForegroundColor Yellow
        }

        $dashPath = Join-Path $OutputDir 'OCI-Dashboard.html'

        if (Get-Command -Name 'Export-DynamicDashboardHtml' -ErrorAction SilentlyContinue) {
            Export-DynamicDashboardHtml -Data $dashboardRows `
                -OutputPath $dashPath `
                -ReportTitle 'OCI Discovery Dashboard' `
                -CardField 'Type','State' `
                -StatusField 'State'
        }
        else {
            Write-Warning "No dashboard function available. Exporting as JSON instead."
            $jsonPath = Join-Path $OutputDir "OCI-Plan-$(Get-Date -Format yyyyMMdd-HHmmss).json"
            $plan | Export-DiscoveryPlan -Format JSON -Path $jsonPath
            Write-Host "JSON exported: $jsonPath" -ForegroundColor Green
            break
        }

        Write-Host ""
        Write-Host "Dashboard generated: $dashPath" -ForegroundColor Green
        Write-Host "  Devices: $($devicePlan.Count)  |  Monitors: $($dashboardRows.Count)" -ForegroundColor White

        $nmConsolePaths = @(
            "${env:ProgramFiles(x86)}\Ipswitch\WhatsUp\Html\NmConsole"
            "${env:ProgramFiles}\Ipswitch\WhatsUp\Html\NmConsole"
        )
        $nmConsolePath = if (-not $SkipDashboardDeployment) { $nmConsolePaths | Where-Object { Test-Path $_ } | Select-Object -First 1 }
        if ($nmConsolePath) {
            $wugDashDir = Join-Path $nmConsolePath 'dashboards'
            if (-not (Test-Path $wugDashDir)) { New-Item -ItemType Directory -Path $wugDashDir -Force | Out-Null }
            $wugDashPath = Join-Path $wugDashDir 'OCI-Dashboard.html'
            try {
                Copy-Item -Path $dashPath -Destination $wugDashPath -Force
                Write-Host "Copied to WUG: $wugDashPath" -ForegroundColor Green
                Write-Host "  Access via WUG web UI: /NmConsole/dashboards/OCI-Dashboard.html" -ForegroundColor Cyan
            }
            catch {
                Write-Warning "Could not copy to NmConsole (run as admin?): $_"
            }
            Deploy-DashboardWebConfig -Path $wugDashDir
        }
    }
    '6' {
        Write-Host "No action taken." -ForegroundColor Gray
    }
    default {
        Write-Host "Invalid choice." -ForegroundColor Red
    }
}
} # end foreach actionsToRun

Write-Host ""
Write-Host "Re-run anytime to discover new OCI resources." -ForegroundColor Cyan

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAAKlxi+wMbfTSD
# /1pRIRlyvKNB1LBOhnRGv766397foaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAI
# RPtQczx1JQDhk068cs4C8PjtIKnLLUtHlTY27nVm6jANBgkqhkiG9w0BAQEFAASC
# AgCM1c0NZzaWU7jOwp0QNZzLGy05r6kr0BRoA/XKdlZF8uDF70kwG7wBCcwlCpmH
# JbQGWGvlBP8+GJzK69nK3jOvJiW+pLR+hyMAfWQpBAGVAPwPFBrRpOrsu8TVP7dw
# Fyw+Ispj1+2LdK4Z3Zri474Befff9iEo9Z40ojEvD2E2bhtUrt70IbZNAGHc1KOE
# kIdvBQxoKCNPQ7oYs+9NrQfQL1xxlKt5MOmOTur7WHZQE2dtJKfRHZVHpqnj0ApJ
# vDGa2N53eYvpvXjV265J0prHFQEdth+vetRzuMoHak0vv4PUl2x5HfGzLg9H+d0B
# RSStp09U+XR9i8qHv5z1Ehyd2HlE08/kknHceOMJHcHngOrN43jp+M+jN8pd+Ceo
# u6UBogOuyrryt+ZUQcVpr5R3Fk9+fSro4P81Uj5aWZPVQrwCmUnbbTu22s5hxeuo
# sTvBo/gqP63s5wBC7jP3hFaW7BeYGGvpdi9CcwA8/xKrZq/T9LnayibwFItYid2L
# TGlsOU7xLKWc1kt4bcZcGvrI1BxZSJrO8VG32ZsEo8HVGKdN3UGez4UFGl+SuR7D
# 6Yuj2+Qo0m7e9v3IPyoWhvsfL6Wfe+hALSUZJYkwlYh3oLXYrO0oVLknHqa2Dngm
# 0sQsODjYnkAdRSq7Vob6K2Z1/ZnG5nM0ykwXeOP/JeTM6aGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDEyMDE3MjVaMC8GCSqGSIb3DQEJBDEiBCBNSPlasX7r
# VFqEBm5jpIcY1TtJtvL4mGB8FOl6gMMmbjANBgkqhkiG9w0BAQEFAASCAgCr8GjQ
# gObCOO/JAZQd37VxPms8UJSifa3m8ISwb2LMKonoLOAbRHjKfhacrEBcc5rxQb6b
# XfaohxpffJ/BUWAA1ZaqeRW47JcXL4GFj4voif5nEojOYBYo+N3knpbF8wEnvFL0
# RKtXtJSIoinIUx+Ohs/XBpm4ePlg/rfboscmEvhu9gI42uTk3eKmJCm7bRn/Wdmw
# W3qLdK8wjwCMSX3Rq7+2IF2lJK+Dn0/b3gN8lQr15YVzvJ49ZYzIhK8s9VHxOLaY
# Yu8YURgpOj+yXRUeJKOFLmWkkMSdpcWpafxP9CXWDrCLmfx1u45bR7KLwPvlUb3l
# 1V8bH5tWr9n/LNz9UPrKpAqwuQp5/CIxjUda2WevsvuGU5XZk89agz02gSmF+kdr
# 3wIN+3Fwj/BwzUvlYNX1uNWperbitg5c8TG5Sm9yygD6XhdgNiAyNpqzWya4gUwX
# 9CZDhfNb1MROvbu992cyDAUqhYfkRnMuAGLFiHlqoM1ey9uVe4br+fBaf4f8EhLU
# Mjssv2SunADd173hKoN/l/1QtV0DxBcELUQ7j7U+WHPiUs0ckedTwMfJuAQcPmNe
# ZZCrd3eXw0o8WXHeA33slMS9rvLd+HswtP6AONWqHO4hK8C62lEkMMR9npI5qjD9
# 6v46hbJmxPfe0y+fDseZS7LN5839OVV1RBhvMg==
# SIG # End signature block
