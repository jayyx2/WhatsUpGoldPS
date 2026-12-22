<#
.SYNOPSIS
    Discover a local UniFi Network application and optionally create WUG REST monitors.

.DESCRIPTION
    Uses the local Network Integration API (X-API-KEY) to discover sites and
    all adopted devices, connected clients, networks, Wi-Fi broadcasts, WANs,
    and available site configuration catalogs. API keys are requested through
    the DPAPI discovery vault. Adopted hardware is created or reconciled as WUG
    devices with UniFi attributes and per-device REST monitor assignments.
    Optionally includes Protect device inventory and controller-assigned health
    monitors, using the Network key or a separately stored Protect key.

    WUG cannot resolve credential variables in REST custom-header property bags.
    A WUG push therefore stores the read-only API key in each monitor template.
    Pass -AllowApiKeyInMonitorLibrary to explicitly acknowledge this exposure.
    WUG PowerShell monitors can read an assigned REST credential at poll time,
    but UniFi currently creates REST monitors, not credential-backed PowerShell
    monitors. Network and Protect may require different credentials.

.PARAMETER Target
    Local UniFi console address or hostname. Prompts when omitted; the controller must already exist in WUG for a push.

.PARAMETER ApiPort
    HTTPS API port. Default: 443. Prompts in interactive mode when omitted.

.PARAMETER ApiPathPrefix
    Path before /v1. Default for UniFi OS consoles: /proxy/network/integration.

.PARAMETER MaxDevicesPerSite
    Maximum adopted devices to create per-device monitors for on each site. Default: 100.
    A WUG push is refused if any site exceeds this limit.

.PARAMETER IncludeProtect
    Include Protect cameras, sensors, lights, bridges, and link stations.

.PARAMETER UseSeparateProtectKey
    Resolve a separate Protect API key from the discovery vault.

.PARAMETER Action
    PushToWUG, ExportJSON, ExportCSV, ShowTable, Dashboard, DashboardAndPush, or None.

.PARAMETER WUGServer
    WhatsUp Gold server address. Default: 192.168.74.74.

.PARAMETER WUGCredential
    PSCredential for WhatsUp Gold admin login.

.PARAMETER OutputPath
    Directory for inventory dashboards and exports.

.PARAMETER AllowApiKeyInMonitorLibrary
    Acknowledge that WUG REST monitor templates store the UniFi API key.

.PARAMETER IgnoreCertErrors
    Explicitly disable TLS certificate validation for this UniFi controller.
    Disabled by default.

.PARAMETER PlanOutputPath
    Optional secret-redacted CLIXML monitor plan for the discovery runner.

.PARAMETER NonInteractive
    Suppress prompts; the target and saved UniFi API key must already be available.

.EXAMPLE
    .\Setup-UniFi-Discovery.ps1 -Target '192.168.1.235' -Action Dashboard

.EXAMPLE
    .\Setup-UniFi-Discovery.ps1 -Target '192.168.1.235' -Action PushToWUG -AllowApiKeyInMonitorLibrary
#>
[CmdletBinding()]
param(
    [string]$Target,

    [ValidateRange(1, 65535)]
    [int]$ApiPort = 443,

    [string]$ApiPathPrefix = '/proxy/network/integration',

    [ValidateRange(1, 2147483647)]
    [int]$MaxDevicesPerSite = 100,

    [switch]$IncludeProtect,

    [switch]$UseSeparateProtectKey,

    [ValidateSet('PushToWUG', 'ExportJSON', 'ExportCSV', 'ShowTable', 'Dashboard', 'DashboardAndPush', 'None')]
    [string]$Action,

    [string]$WUGServer = '192.168.74.74',

    [PSCredential]$WUGCredential,

    [string]$OutputPath,

    [string]$PlanOutputPath,

    [switch]$AllowApiKeyInMonitorLibrary,

    [switch]$IgnoreCertErrors,

    [switch]$NonInteractive
)

if (-not $Target) {
    if ($NonInteractive) { throw 'Target is required in non-interactive mode.' }
    $Target = Read-Host -Prompt 'UniFi console address or hostname'
}
if ([string]::IsNullOrWhiteSpace($Target)) { throw 'A UniFi console target is required.' }
if ($UseSeparateProtectKey -and -not $IncludeProtect) { throw 'UseSeparateProtectKey requires IncludeProtect.' }
Write-Host '=== UniFi Network Discovery ===' -ForegroundColor Cyan
Write-Host "  Controller: $Target`:$ApiPort"
Write-Host "  API path:   $ApiPathPrefix"

if (-not $PSBoundParameters.ContainsKey('ApiPort') -and -not $NonInteractive) {
    $portInput = Read-Host -Prompt 'UniFi HTTPS API port [default: 443]'
    if ($portInput -and $portInput -match '^\d+$') { $ApiPort = [int]$portInput }
}

if (-not $OutputPath) {
    if ($NonInteractive) { $OutputPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output' }
    else { $OutputPath = $env:TEMP }
}
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }
Write-Host "  Output:     $OutputPath"

$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
. (Join-Path $scriptDir 'DiscoveryHelpers.ps1')
. (Join-Path $scriptDir 'DiscoveryProvider-UniFi.ps1')
$dashboardPath = Join-Path (Split-Path $scriptDir -Parent) 'reports\Export-DynamicDashboardHtml.ps1'
if (Test-Path $dashboardPath) { . $dashboardPath }

$credentialSplat = @{
    Name = "UniFi.$Target.Token"
    CredType = 'BearerToken'
    ProviderLabel = 'UniFi'
}
if ($NonInteractive) { $credentialSplat.NonInteractive = $true }
elseif ($Action) { $credentialSplat.AutoUse = $true }

try {
    $currentPhase = 'API key resolution'
    Write-Host "Authentication: resolving API key from vault entry 'UniFi.$Target.Token' ..." -ForegroundColor Cyan
    $apiKey = Resolve-DiscoveryCredential @credentialSplat
    if (-not $apiKey) {
        Write-Error "No UniFi API key available for '$Target'. Exiting."
        return
    }
    Write-Host 'Authentication: API key resolved; secret value will not be displayed.' -ForegroundColor Green

    $discoveryCredential = @{ ApiToken = $apiKey }
    if ($UseSeparateProtectKey) {
        $protectCredentialSplat = @{
            Name = "UniFi.$Target.Protect.Token"
            CredType = 'BearerToken'
            ProviderLabel = 'UniFi Protect'
        }
        if ($NonInteractive) { $protectCredentialSplat.NonInteractive = $true }
        elseif ($Action) { $protectCredentialSplat.AutoUse = $true }
        $protectKey = Resolve-DiscoveryCredential @protectCredentialSplat
        if (-not $protectKey) { throw "No UniFi Protect API key available for '$Target'." }
        $discoveryCredential['ProtectApiToken'] = $protectKey
    }

    $currentPhase = 'UniFi API discovery'
    Write-Host "Discovery: querying UniFi Network API on $Target`:$ApiPort ..." -ForegroundColor Cyan
    if ($IgnoreCertErrors) {
        Write-Warning 'TLS certificate validation is explicitly disabled for this UniFi controller session.'
    }
    $plan = Invoke-Discovery -ProviderName 'UniFi' `
        -Target @($Target) `
        -ApiPort $ApiPort `
        -Credential $discoveryCredential `
        -Options @{ ApiPathPrefix = $ApiPathPrefix; MaxDevicesPerSite = $MaxDevicesPerSite; IncludeProtect = [bool]$IncludeProtect } `
        -IgnoreCertErrors ([bool]$IgnoreCertErrors)

    if (-not $plan -or $plan.Count -eq 0) { throw 'UniFi discovery returned no monitor plan.' }

    if ($PlanOutputPath) { Export-DiscoveryRunnerPlan -Plan @($plan) -Path $PlanOutputPath }

    $active = @($plan | Where-Object ItemType -eq 'ActiveMonitor')
    $performance = @($plan | Where-Object ItemType -eq 'PerformanceMonitor')
    $inventoryCarrier = $plan | Where-Object { $_.UniFiInventoryRows } | Select-Object -First 1
    $inventoryRows = @($inventoryCarrier.UniFiInventoryRows)
    $adoptedDevices = @($inventoryCarrier.UniFiAdoptedDevices)
    Write-Host "UniFi discovery complete for $Target." -ForegroundColor Green
    Write-Host "  Inventory records:    $($inventoryRows.Count)"
    Write-Host "  Adopted devices:      $($adoptedDevices.Count)"
    Write-Host "  Active monitors:      $(@($active | Select-Object -ExpandProperty Name -Unique).Count) unique templates / $($active.Count) assignments"
    Write-Host "  Performance monitors: $(@($performance | Select-Object -ExpandProperty Name -Unique).Count) unique templates / $($performance.Count) assignments"
    Write-Host "  Plan items:           $($plan.Count)"
    $inventoryRows | Group-Object -Property Type | Sort-Object -Property Name | ForEach-Object {
        Write-Host ('    {0,-22} {1,5}' -f $_.Name, $_.Count) -ForegroundColor Gray
    }
    $insightRows = @($inventoryRows | Where-Object { -not [string]::IsNullOrWhiteSpace($_.Insight) })
    Write-Host "  Insight-bearing rows: $($insightRows.Count)"

    $choice = $null
    if ($Action) {
        $choice = switch ($Action) {
            'PushToWUG' { '1' }
            'ExportJSON' { '2' }
            'ExportCSV' { '3' }
            'ShowTable' { '4' }
            'Dashboard' { '5' }
            'None' { '6' }
            'DashboardAndPush' { '7' }
        }
    }
    if (-not $choice -and $NonInteractive) { $choice = '5' }
    if (-not $choice) {
        Write-Host ''
        Write-Host 'What would you like to do?' -ForegroundColor Cyan
        Write-Host '  [1] Push devices, attributes, and monitors to WhatsUp Gold'
        Write-Host '  [2] Export inventory and monitor plan to JSON'
        Write-Host '  [3] Export inventory and monitor plan to CSV'
        Write-Host '  [4] Show inventory table'
        Write-Host '  [5] Generate UniFi inventory dashboard'
        Write-Host '  [6] Exit without additional output'
        Write-Host '  [7] Dashboard + Push to WUG'
        Write-Host ''
        $choice = Read-Host -Prompt 'Choice [1-7]'
    }

    Write-Host "Selected action: $(if ($Action) { $Action } else { $choice })" -ForegroundColor Cyan
    $actionsToRun = if ($choice -eq '7') { @('5', '1') } else { @($choice) }
    $pushToWug = $false
    foreach ($currentChoice in $actionsToRun) {
        switch ($currentChoice) {
            '1' { $pushToWug = $true }
            '2' {
                $currentPhase = 'JSON export'
                Write-Host 'Export: preparing secret-redacted JSON inventory and monitor plan ...' -ForegroundColor Cyan
                $safePlan = @($plan | Export-DiscoveryPlan -Format Object)
                $export = [ordered]@{
                    Controller = $Target
                    GeneratedAt = (Get-Date).ToString('o')
                    Inventory = $inventoryRows
                    MonitorPlan = $safePlan
                }
                $encoding = New-Object System.Text.UTF8Encoding($true)
                $exportPath = Join-Path $OutputPath 'UniFi-Inventory.json'
                [System.IO.File]::WriteAllText($exportPath, ($export | ConvertTo-Json -Depth 8), $encoding)
                Write-Host "Exported secret-redacted UniFi inventory and monitor plan to $exportPath" -ForegroundColor Green
                return
            }
            '3' {
                $currentPhase = 'CSV export'
                Write-Host 'Export: writing inventory and monitor-plan CSV files ...' -ForegroundColor Cyan
                $inventoryRows | Export-Csv -Path (Join-Path $OutputPath 'UniFi-Inventory.csv') -NoTypeInformation -Encoding UTF8
                $plan | Export-DiscoveryPlan -Format CSV -Path (Join-Path $OutputPath 'UniFi-Monitor-Plan.csv')
                Write-Host "Exported UniFi inventory and monitor plan to $OutputPath" -ForegroundColor Green
                return
            }
            '4' {
                Write-Host 'Display: formatting inventory rows ...' -ForegroundColor Cyan
                $inventoryRows | Select-Object Type,Site,Name,State,Address,Model,Firmware,CPU,Memory,RadioRetryPct,Insight,Severity | Format-Table -AutoSize
                return
            }
            '5' {
                $currentPhase = 'dashboard generation'
                Write-Host 'Dashboard: rendering UniFi inventory and insight report ...' -ForegroundColor Cyan
                if (-not (Get-Command -Name 'Export-DynamicDashboardHtml' -ErrorAction SilentlyContinue)) {
                    throw 'Export-DynamicDashboardHtml.ps1 is required for the UniFi inventory dashboard.'
                }
                $inventoryDashboard = Join-Path $OutputPath 'UniFi-Inventory-Dashboard.html'
                Export-DynamicDashboardHtml -Data $inventoryRows -OutputPath $inventoryDashboard `
                    -ReportTitle 'UniFi Network Inventory and Insights' -CardField Type,Severity -StatusField Severity -ExportPrefix 'unifi_inventory'
                Write-Host "Inventory dashboard: $inventoryDashboard" -ForegroundColor Green
                if ($actionsToRun.Count -eq 1) { return }
            }
            '6' { return }
        }
    }

    if (-not $pushToWug) { return }
    if (-not $inventoryCarrier -or -not $inventoryCarrier.PSObject.Properties['UniFiMonitorLimitSites']) {
        throw 'Discovery plan did not include UniFi monitor limit metadata; refusing WUG push.'
    }
    $limitedSites = @($inventoryCarrier.UniFiMonitorLimitSites | Where-Object { $_ })
    if ($limitedSites.Count -gt 0) {
        throw "UniFi per-device monitor limit ($MaxDevicesPerSite) was exceeded for: $($limitedSites -join ', '). Increase -MaxDevicesPerSite before pushing to WUG."
    }
    $currentPhase = 'WUG push acknowledgement'
    Write-Host 'WUG push: preparing controller, adopted devices, attributes, and REST monitors.' -ForegroundColor Cyan
    if (-not $AllowApiKeyInMonitorLibrary) {
        if ($NonInteractive) {
            throw 'WUG REST templates require a static API-key header. For non-interactive pushes, pass -AllowApiKeyInMonitorLibrary after reviewing the storage risk.'
        }
        $acknowledgement = Read-Host -Prompt 'WUG REST monitors store the UniFi API key in their custom header. Type YES to acknowledge and continue'
        if ($acknowledgement -cne 'YES') {
            Write-Warning 'WUG push canceled; no WUG devices or monitors were changed.'
            return
        }
    }

    $currentPhase = 'WUG connection'
    Write-Host "WUG push: loading module and connecting to $WUGServer ..." -ForegroundColor Cyan
    $repoRoot = Split-Path (Split-Path $scriptDir -Parent) -Parent
    Import-Module (Join-Path $repoRoot 'WhatsUpGoldPS.psd1') -Force -ErrorAction Stop
    if (-not (Connect-WUGDiscoveryServer -WUGServer $WUGServer -WUGCredential $WUGCredential)) { throw 'Could not connect to WhatsUp Gold.' }
    Write-Host 'WUG push: connected.' -ForegroundColor Green

    $currentPhase = 'WUG controller lookup'
    Write-Host "WUG push: locating existing controller device '$Target' ..." -ForegroundColor Cyan
    $deviceMatch = Find-WUGDiscoveryDeviceMatch -Name $Target -Address $Target
    if ($deviceMatch.LookupFailed) { throw "WUG device lookup failed: $($deviceMatch.Error)" }
    if (-not $deviceMatch.Found) { throw "Controller '$Target' is not an existing WUG device; refusing to create a duplicate." }
    $deviceId = [int]$deviceMatch.Device.id
    Write-Host "WUG push: controller found (device ID $deviceId)." -ForegroundColor Green

    if (-not $inventoryCarrier) { throw 'Discovery plan did not include UniFi inventory metadata.' }
    $wugDeviceByApiId = @{}
    $wugDeviceIds = New-Object 'System.Collections.Generic.List[int]'
    [void]$wugDeviceIds.Add($deviceId)
    $controllerAddress = [string]$deviceMatch.Device.networkAddress

    $currentPhase = 'adopted-device reconciliation'
    Write-Host "WUG push: reconciling $($adoptedDevices.Count) adopted device(s) by name and IP ..." -ForegroundColor Cyan
    $deviceIndex = 0
    foreach ($inventoryDevice in $adoptedDevices) {
        $deviceIndex++
        $ipAddress = [string]$inventoryDevice.Address
        Write-Verbose "WUG device $deviceIndex/$($adoptedDevices.Count): '$($inventoryDevice.DisplayName)' ($ipAddress)."
        $parsedAddress = $null
        $isIPv4 = [System.Net.IPAddress]::TryParse($ipAddress, [ref]$parsedAddress) -and
            $parsedAddress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork
        if (-not $isIPv4) {
            Write-Warning "UniFi device '$($inventoryDevice.Name)' has no IPv4 address; its REST monitors will remain on the controller device."
            $wugDeviceByApiId[$inventoryDevice.ApiDeviceId] = $deviceId
            continue
        }

        if ($controllerAddress -and $ipAddress -eq $controllerAddress) {
            $wugDeviceId = $deviceId
            Write-Host "  [$deviceIndex/$($adoptedDevices.Count)] '$($inventoryDevice.Name)' matches the controller device." -ForegroundColor Gray
        }
        else {
            $inventoryMatch = Find-UniFiWUGDeviceMatch -Device $inventoryDevice

            if ($inventoryMatch.Found) {
                $wugDeviceId = [int]$inventoryMatch.Device.id
                Write-Host "  [$deviceIndex/$($adoptedDevices.Count)] Found '$($inventoryDevice.DisplayName)' (WUG ID $wugDeviceId); updating $($inventoryDevice.Attributes.Count) attributes." -ForegroundColor Gray
                foreach ($attributeName in $inventoryDevice.Attributes.Keys) {
                    $attributeValue = [string]$inventoryDevice.Attributes[$attributeName]
                    if ([string]::IsNullOrWhiteSpace($attributeValue)) { continue }
                    Set-WUGDeviceAttribute -DeviceId $wugDeviceId -Name $attributeName -Value $attributeValue -Confirm:$false -ErrorAction Stop | Out-Null
                }
            }
            else {
                Write-Host "  [$deviceIndex/$($adoptedDevices.Count)] Creating '$($inventoryDevice.DisplayName)' at $ipAddress ..." -ForegroundColor Yellow
                $wugAttributes = @()
                foreach ($attributeName in $inventoryDevice.Attributes.Keys) {
                    $attributeValue = [string]$inventoryDevice.Attributes[$attributeName]
                    if ([string]::IsNullOrWhiteSpace($attributeValue)) { continue }
                    $wugAttributes += [PSCustomObject]@{ name = $attributeName; value = $attributeValue }
                }
                $primaryRole = if ($inventoryDevice.DeviceType -eq 'Switch') { 'Switch' }
                    elseif ($inventoryDevice.DeviceType -eq 'Gateway') { 'Router' }
                    else { 'Device' }
                $newDevice = Add-WUGDeviceTemplate -displayName $inventoryDevice.DisplayName `
                    -DeviceAddress $ipAddress -Hostname $inventoryDevice.Name -Brand 'Ubiquiti' `
                    -PrimaryRole $primaryRole -Note 'Discovered from the local UniFi Network Integration API.' `
                    -NoDefaultActiveMonitor -Attributes $wugAttributes -ErrorAction Stop
                if ($newDevice.errors -or -not $newDevice.idMap) {
                    throw "WUG did not return a device ID for '$($inventoryDevice.DisplayName)'."
                }
                $wugDeviceId = [int]($newDevice.idMap | Select-Object -First 1).resultId
                Write-Host "    Created WUG device ID $wugDeviceId with $($wugAttributes.Count) UniFi attributes." -ForegroundColor Green
            }
        }

        $wugDeviceByApiId[$inventoryDevice.ApiDeviceId] = $wugDeviceId
        if (-not $wugDeviceIds.Contains($wugDeviceId)) { [void]$wugDeviceIds.Add($wugDeviceId) }
    }

    $currentPhase = 'controller attribute synchronization'
    Write-Host "WUG push: synchronizing $($inventoryCarrier.Attributes.Count) controller attributes ..." -ForegroundColor Cyan
    foreach ($attributeName in $inventoryCarrier.Attributes.Keys) {
        $attributeValue = [string]$inventoryCarrier.Attributes[$attributeName]
        if ([string]::IsNullOrWhiteSpace($attributeValue)) { continue }
        Set-WUGDeviceAttribute -DeviceId $deviceId -Name $attributeName -Value $attributeValue -Confirm:$false -ErrorAction Stop | Out-Null
    }

    # A failed library read must stop the push; it must never be treated as an empty library.
    $currentPhase = 'monitor library reconciliation'
    Write-Host 'WUG push: reading active and performance monitor libraries ...' -ForegroundColor Cyan
    $activeLibrary = Get-WUGMonitorLibraryMap -Type active -ErrorAction Stop
    $perfLibrary = Get-WUGMonitorLibraryMap -Type performance -ErrorAction Stop
    $uniqueActive = @{}
    foreach ($item in $active) { if (-not $uniqueActive.ContainsKey($item.Name)) { $uniqueActive[$item.Name] = $item } }
    $uniquePerf = @{}
    foreach ($item in $performance) { if (-not $uniquePerf.ContainsKey($item.Name)) { $uniquePerf[$item.Name] = $item } }

    $missingActive = @($uniqueActive.Keys | Where-Object { -not $activeLibrary.ContainsKey($_) })
    $missingPerf = @($uniquePerf.Keys | Where-Object { -not $perfLibrary.ContainsKey($_) })
    Write-Host "  Active templates: $($uniqueActive.Count) planned, $($missingActive.Count) to create, $($uniqueActive.Count - $missingActive.Count) already present." -ForegroundColor Gray
    Write-Host "  Performance templates: $($uniquePerf.Count) planned, $($missingPerf.Count) to create, $($uniquePerf.Count - $missingPerf.Count) already present." -ForegroundColor Gray

    if ($missingActive.Count -gt 0) {
        $templates = @()
        $index = 0
        foreach ($name in $missingActive) {
            $mp = $uniqueActive[$name].MonitorParams
            $templates += @{
                templateId = "unifi_act_$index"
                name = $name
                description = 'UniFi Network REST API active monitor'
                useInDiscovery = $false
                hasSensitiveData = $true
                monitorTypeInfo = @{ baseType = 'active'; classId = 'f0610672-d515-4268-bd21-ac5ebb1476ff' }
                propertyBags = @(
                    @{ name = 'MonRestApi:RestUrl'; value = [string]$mp.RestApiUrl }
                    @{ name = 'MonRestApi:HttpMethod'; value = 'GET' }
                    @{ name = 'MonRestApi:HttpTimeoutMs'; value = [string]$mp.RestApiTimeoutMs }
                    @{ name = 'MonRestApi:IgnoreCertErrors'; value = $(if ($IgnoreCertErrors) { '1' } else { '0' }) }
                    @{ name = 'MonRestApi:UseAnonymousAccess'; value = '1' }
                    @{ name = 'MonRestApi:CustomHeader'; value = [string]$mp.RestApiCustomHeader }
                    @{ name = 'MonRestApi:DownIfResponseCodeIsIn'; value = [string]$mp.RestApiDownIfResponseCodeIsIn }
                    @{ name = 'MonRestApi:ComparisonList'; value = [string]$mp.RestApiComparisonList }
                    @{ name = 'Cred:Type'; value = '8192' }
                )
            }
            $index++
        }
        for ($offset = 0; $offset -lt $templates.Count; $offset += 50) {
            $end = [Math]::Min($offset + 49, $templates.Count - 1)
            $batch = @($templates[$offset..$end])
            Write-Host "  Creating active monitor batch $([int]($offset / 50) + 1)/$([Math]::Ceiling($templates.Count / 50.0)) ($($batch.Count) templates) ..." -ForegroundColor Gray
            $null = Add-WUGMonitorTemplate -ActiveMonitors $batch -ErrorAction Stop
        }
    }

    if ($missingPerf.Count -gt 0) {
        $templates = @()
        $index = 0
        foreach ($name in $missingPerf) {
            $mp = $uniquePerf[$name].MonitorParams
            $templates += @{
                templateId = "unifi_perf_$index"
                name = $name
                description = 'UniFi Network REST API performance monitor'
                hasSensitiveData = $true
                monitorTypeInfo = @{ baseType = 'performance'; classId = '987bb6a4-70f4-4f46-97c6-1c9dd1766437' }
                propertyBags = @(
                    @{ name = 'RdcRestApi:RestUrl'; value = [string]$mp.RestApiUrl }
                    @{ name = 'RdcRestApi:JsonPath'; value = [string]$mp.RestApiJsonPath }
                    @{ name = 'RdcRestApi:HttpMethod'; value = 'GET' }
                    @{ name = 'RdcRestApi:HttpTimeoutMs'; value = [string]$mp.RestApiHttpTimeoutMs }
                    @{ name = 'RdcRestApi:IgnoreCertErrors'; value = $(if ($IgnoreCertErrors) { '1' } else { '0' }) }
                    @{ name = 'RdcRestApi:UseAnonymousAccess'; value = '1' }
                    @{ name = 'RdcRestApi:CustomHeader'; value = [string]$mp.RestApiCustomHeader }
                    @{ name = 'Cred:Type'; value = '8192' }
                )
            }
            $index++
        }
        for ($offset = 0; $offset -lt $templates.Count; $offset += 50) {
            $end = [Math]::Min($offset + 49, $templates.Count - 1)
            $batch = @($templates[$offset..$end])
            Write-Host "  Creating performance monitor batch $([int]($offset / 50) + 1)/$([Math]::Ceiling($templates.Count / 50.0)) ($($batch.Count) templates) ..." -ForegroundColor Gray
            $null = Add-WUGMonitorTemplate -PerformanceMonitors $batch -ErrorAction Stop
        }
    }

    $activeLibrary = Get-WUGMonitorLibraryMap -Type active -ErrorAction Stop
    $perfLibrary = Get-WUGMonitorLibraryMap -Type performance -ErrorAction Stop
    $unresolvedActive = @($uniqueActive.Keys | Where-Object { -not $activeLibrary.ContainsKey($_) })
    $unresolvedPerf = @($uniquePerf.Keys | Where-Object { -not $perfLibrary.ContainsKey($_) })
    if ($unresolvedActive.Count -or $unresolvedPerf.Count) {
        throw "Monitor templates did not reconcile. Unresolved active=$($unresolvedActive.Count), performance=$($unresolvedPerf.Count). No assignments made."
    }
    Write-Host "WUG push: monitor library reconciled ($($activeLibrary.Count) active and $($perfLibrary.Count) performance templates available)." -ForegroundColor Green

    $activeAssignments = @{}
    $performanceAssignments = @{}
    foreach ($name in $uniqueActive.Keys) {
        $targetDeviceId = $deviceId
        $apiDeviceId = [string]$uniqueActive[$name].Attributes['UniFi.AdoptedDeviceId']
        if ($apiDeviceId -and $wugDeviceByApiId.ContainsKey($apiDeviceId)) {
            $targetDeviceId = [int]$wugDeviceByApiId[$apiDeviceId]
        }
        if (-not $activeAssignments.ContainsKey($targetDeviceId)) {
            $activeAssignments[$targetDeviceId] = New-Object 'System.Collections.Generic.List[int]'
        }
        [void]$activeAssignments[$targetDeviceId].Add([int]$activeLibrary[$name])
    }
    foreach ($name in $uniquePerf.Keys) {
        $targetDeviceId = $deviceId
        $apiDeviceId = [string]$uniquePerf[$name].Attributes['UniFi.AdoptedDeviceId']
        if ($apiDeviceId -and $wugDeviceByApiId.ContainsKey($apiDeviceId)) {
            $targetDeviceId = [int]$wugDeviceByApiId[$apiDeviceId]
        }
        if (-not $performanceAssignments.ContainsKey($targetDeviceId)) {
            $performanceAssignments[$targetDeviceId] = New-Object 'System.Collections.Generic.List[int]'
        }
        [void]$performanceAssignments[$targetDeviceId].Add([int]$perfLibrary[$name])
    }

    $assignmentTargets = @($activeAssignments.Keys) + @($performanceAssignments.Keys) | Select-Object -Unique
    $activeAssignedCount = 0
    $performanceAssignedCount = 0
    $currentPhase = 'monitor assignment'
    Write-Host "WUG push: assigning monitors across $($assignmentTargets.Count) device(s) ..." -ForegroundColor Cyan
    foreach ($targetDeviceId in $assignmentTargets) {
        if ($activeAssignments.ContainsKey($targetDeviceId)) {
            $sync = Sync-WUGDiscoveryMonitorAssignments -DeviceId $targetDeviceId -Type active `
                -MonitorId $activeAssignments[$targetDeviceId].ToArray() -Confirm:$false
            if ($sync.Failed) { throw "Failed to assign $($sync.Failed) active monitor(s) to WUG device $targetDeviceId." }
            $activeAssignedCount += $sync.Assigned
        }
        if ($performanceAssignments.ContainsKey($targetDeviceId)) {
            $sync = Sync-WUGDiscoveryMonitorAssignments -DeviceId $targetDeviceId -Type performance `
                -MonitorId $performanceAssignments[$targetDeviceId].ToArray() -PerfPollingIntervalMinutes 10 -Confirm:$false
            if ($sync.Failed) { throw "Failed to assign $($sync.Failed) performance monitor(s) to WUG device $targetDeviceId." }
            $performanceAssignedCount += $sync.Assigned
        }
    }

    $currentPhase = 'device-group synchronization'
    Write-Host "WUG push: synchronizing UniFi-WhatsUpGoldPS group with $($wugDeviceIds.Count) device(s) ..." -ForegroundColor Cyan
    $group = Sync-WUGDiscoveryDeviceGroup -Name 'UniFi-WhatsUpGoldPS' -DeviceId $wugDeviceIds.ToArray() `
        -Description 'UniFi Network controllers and adopted devices managed by WhatsUpGoldPS discovery.' -Confirm:$false
    if (-not $group -or $group.Error -or -not $group.GroupId) {
        throw "Could not synchronize the UniFi device group: $($group.Error)"
    }

    Write-Host "Push complete: $($wugDeviceIds.Count) WUG devices; $activeAssignedCount active and $performanceAssignedCount performance monitors assigned." -ForegroundColor Green
    if ($group.GroupId) { Write-Host "  Group: UniFi-WhatsUpGoldPS (ID $($group.GroupId)); added $($group.Added)." }
    Write-Host 'WUG push completed successfully.' -ForegroundColor Green
}
catch {
    Write-Warning "UniFi workflow failed during '$currentPhase': $($_.Exception.Message)"
    throw
}
finally {
    $apiKey = $null
    $protectKey = $null
    $discoveryCredential = $null
    $credentialSplat = $null
    Write-Verbose 'UniFi API key references cleared from the setup script scope.'
}
# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAOCvveB1uzHO/H
# 8R4LKUfqnODd5fq2OrENrrL/QnSVb6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAb
# UB2qgCrUkFgGgGGGQgr8DHZMyMzOP8CcgfumFk2wljANBgkqhkiG9w0BAQEFAASC
# AgCgdGrQ5K8j1Hq27ziT5Gbc4JIrjOG2A+taPwqSYsj1U8pGfIV2144nD/qBWBBS
# tyKU63nEOuoEIdmH2TZ/1y/01+a2jr6qK45tMppFhMxHl3Bhgc96FRSb7DA8Z8I5
# eEimRdMJdd8SH19LlHVOCmdYSoEjNqd5wMrlm7NewNlMWI9uEZio3Xw4ADCMmozF
# NHU71Ah2vV9UnrEsHm5zFeDZgdjRSj1Jp0iAkI+DQr3YBQJOrWXqNH1gCrxdmMi+
# zFZTwXaqXRcZv+SE7dwuNjivlYdmHabKBrg7i2jQZ9E5GCnzdZqBagQJ0gCm3TVP
# v04bT98NF3QWeM+76x8INy7ieZ/ulyPn5FbyBFKGJkTinvcVfuLIId5t02HvvOZ9
# GSH5ek6Srb64kZ+3cQs7gfNZJcQe35T9KB4t8ggnUKqjjwuAdfTtiUsB8fn/nbM7
# 3HqrpCCxhZclijmXUwvTxbL6LARN807F0PwqiD88SFTL6mquXCw4tIhAGQfeBYhw
# qgAYWhpphB3R27tyJ6c7B9Pl7BFFlMqTtWkG1aGhsN0xJwUzzZWbRhbOCaza+I6Y
# 6XfhTSwC0Qhv/NAw8BdK2nui9dgCjYLwlM67/Z1HhFBCtMv3lJ0vSfsZpjqu/BBR
# VkITU5Rc/Mc4iibKUXwZnBMDvB/08Xio/VTVtdMQJgJkRqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjIxODI5MzdaMC8GCSqGSIb3DQEJBDEiBCD/7dxaglh2
# vEm7SEJchblz9yyr6Jy5stpwvDK6cstGGDANBgkqhkiG9w0BAQEFAASCAgA7IKIC
# A+fYhLvi8Bg/JlZU0KIdVDNwG2J5n8xJcUUSmXlqDoAfzQ8EzqoHUqRfwSij4s/a
# fkMRVXuhS1k9h6+dREH6tpgiUzPLj8HWkLizFNuVQiWhM+RyTFzz96w87uUhN0nR
# f/aIo+fTxCiqgRCvh+LGuvl7o960/9+fUKTDZ29hXaNM5kYgeQ0f/kOGBI6wr0d1
# 3cYVmRYyinqeWcFkuxgQR/oL7xuYcaVZI4iaWxlnQqKMxOFx3dVCTSNGo5ZL+06U
# wbAvBQsLfyETDY7xDDMEkImGIZuBPeCFboKFqlWeMJIn0eMKMOWi3ywRwy8DLCTm
# 8AOLBS1Sf3RPuJ3qeSANYBzhJgR9f8luE67dWcrOTRFJGO8GOXx0IDgFjVBHR+1I
# LTDzILeDYh2uYquKxQ0TjU6kDl+kM1DV3FbuPdgzhAwtJjH01Xg/fgwuAdNHSV/9
# DF0Eymd4/SUoJ/ZnqZYkkd2Zl7bhEuu6KP9TRw+eF0VrN48Ah5/8zUJHk/nZlJ0a
# 0eOZLqI9i3viHjhnr1N49OnEwhzibMGlFcxLVOA2vroYDeX2HH9P+zl6rHY+coOF
# 7ExdIsZjPIbKRNXtblZgXRmjqXKnvy2JLq+2SVCHoET1vnieugnH8jBsiP1UTl8d
# HnTEUs5aJh2Sex0PEed2x+cYmbcmcS6+QA6+hA==
# SIG # End signature block
