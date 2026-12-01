<#
.SYNOPSIS
    Azure discovery provider for infrastructure monitoring.

.DESCRIPTION
    Registers an Azure discovery provider that discovers subscriptions,
    resource groups, and resources, then builds a monitor plan suitable
    for WhatsUp Gold or standalone use.

    Uses the Azure REST API directly -- zero external module dependencies.

    Discovery discovers:
      - Azure subscriptions and resource groups
      - Resources (VMs, SQL, App Services, etc.) with provisioning state
      - Resource IPs (public/private for VMs, DNS for services)

    Authentication:
      Service Principal (TenantId + ApplicationId + ClientSecret).
      Stored in DPAPI vault as encrypted bundle.

    Prerequisites:
      1. Service principal with Reader role on target subscriptions
      2. Azure AD app registration with client secret

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Requires: DiscoveryHelpers.ps1 and AzureHelpers.ps1 loaded first
    Encoding: UTF-8 with BOM
#>

# Ensure DiscoveryHelpers is available
if (-not (Get-Command -Name 'Register-DiscoveryProvider' -ErrorAction SilentlyContinue)) {
    $discoveryPath = Join-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) 'DiscoveryHelpers.ps1'
    if (Test-Path $discoveryPath) {
        . $discoveryPath
    }
    else {
        throw "DiscoveryHelpers.ps1 not found. Load it before this provider."
    }
}

# Ensure AzureHelpers is available
$azureHelpersPath = Join-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) '..\azure\AzureHelpers.ps1'
if (Test-Path $azureHelpersPath) {
    . $azureHelpersPath
}

# ============================================================================
# Azure Discovery Provider
# ============================================================================

Register-DiscoveryProvider -Name 'Azure' `
    -MatchAttribute 'DiscoveryHelper.Azure' `
    -AuthType 'BearerToken' `
    -DefaultPort 443 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $false `
    -DiscoverScript {
        param($ctx)

        $items = @()
        $strict = [bool]($ctx.Options -and $ctx.Options.RequireCompletePush)

        # --- Resolve credential ---
        $tenantId = $null
        $appId    = $null
        $secret   = $null

        if ($ctx.Credential) {
            if ($ctx.Credential.TenantId) {
                $tenantId = $ctx.Credential.TenantId
                $appId    = $ctx.Credential.ApplicationId
                $secret   = $ctx.Credential.ClientSecret
            }
            elseif ($ctx.Credential -is [PSCredential]) {
                # Convention: Username = "TenantId|ApplicationId", Password = ClientSecret
                $parts = $ctx.Credential.UserName -split '\|'
                if ($parts.Count -ge 2) {
                    $tenantId = $parts[0]
                    $appId    = $parts[1]
                    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ctx.Credential.Password)
                    try { $secret = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
                    finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
                }
            }
        }

        if (-not $tenantId -or -not $appId -or -not $secret) {
            if ($strict) { throw 'Azure: Strict discovery requires valid service-principal credentials.' }
            Write-Warning "No valid Azure service principal credential available."
            return $items
        }

        # Determine metrics timespan window (default P1D)
        # Wider windows (P7D) help idle resources that produce sparse data.
        # The interval always matches the timespan so we get 1 aggregated bucket.
        $metricsTimespan = 'P1D'
        if ($ctx.Credential -and $ctx.Credential.MetricsTimespan) {
            $metricsTimespan = $ctx.Credential.MetricsTimespan
        }

        # ================================================================
        # Phase 1: Authenticate and enumerate resources
        # ================================================================
        try {
            Write-Host "  Authenticating to Azure tenant $tenantId..." -ForegroundColor DarkGray
            Connect-AzureServicePrincipalREST -TenantId $tenantId -ApplicationId $appId -ClientSecret $secret | Out-Null
            Write-Host "  Authenticated." -ForegroundColor DarkGray
        }
        catch {
            if ($strict) { throw "Azure: Authentication failed: $_" }
            Write-Warning "Failed to authenticate to Azure: $_"
            return $items
        }

        $resourceMap = @{}  # resourceId -> @{ ... }
        $healthTypeSupport = @{}   # FullType -> $true/$false
        $healthFallbackApi = @{}   # FullType -> API version string for ARM GET
        $healthJsonProp    = @{}   # FullType -> property name found in response (e.g. 'availabilityState','enabled','provisioningState')
        $healthJsonValue   = @{}   # FullType -> actual observed value of the health property (e.g. 'Succeeded','Enabled','Active')
        $providerCache = @{}       # namespace -> provider info (for API version lookup)

        try {
            Write-Host "  Listing subscriptions..." -ForegroundColor DarkGray
            $subscriptions = Get-AzureSubscriptionsREST | Where-Object { $_.State -eq 'Enabled' }
            # If target specified, filter to specific subscriptions
            if ($ctx.DeviceIP -and $ctx.DeviceIP -ne $tenantId) {
                $targetSubs = @($ctx.DeviceIP -split '\s*,\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                if ($strict -and @($targetSubs | Where-Object { $_ -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' }).Count -gt 0) {
                    throw 'Azure: Strict discovery requires explicit subscription IDs; tenant-wide or name-based scope is not provably complete.'
                }
                if ($targetSubs.Count -gt 0 -and $targetSubs[0] -ne $tenantId) {
                    $subscriptions = $subscriptions | Where-Object {
                        $_.SubscriptionId -in $targetSubs -or $_.SubscriptionName -in $targetSubs
                    }
                    if ($strict) {
                        $matchedIds = @($subscriptions | ForEach-Object { $_.SubscriptionId } | Select-Object -Unique)
                        foreach ($targetSub in $targetSubs) {
                            if ($targetSub -notin $matchedIds) {
                                throw "Azure: Requested subscription '$targetSub' was not returned as enabled and accessible."
                            }
                        }
                    }
                }
            }
            elseif ($strict) {
                throw 'Azure: Strict discovery requires explicit subscription IDs; tenant-wide scope cannot prove complete resource visibility.'
            }
            Write-Host "  Subscriptions: $(@($subscriptions).Count)" -ForegroundColor DarkGray

            foreach ($sub in $subscriptions) {
                Write-Host "    Subscription: $($sub.SubscriptionName)" -ForegroundColor DarkGray

                # --- Pre-fetch all resources + network data at subscription level ---
                # Reduces hundreds of API calls to ~4 per subscription.
                $subResourceCache = $null
                $netDataCache = $null
                try {
                    $subResourceCache = @(Get-AzureSubscriptionResourcesREST -SubscriptionId $sub.SubscriptionId)
                    Write-Host "      Resources: $(@($subResourceCache).Count) (subscription-level query)" -ForegroundColor DarkGray
                    Write-Host "      Pre-fetching network data for IP resolution..." -ForegroundColor DarkGray
                    $netDataCache = Get-AzureNetworkDataREST -SubscriptionId $sub.SubscriptionId
                    Write-Host "      Network: $($netDataCache.VMIPs.Count) VM IPs, $($netDataCache.PIPs.Count) public IPs, $($netDataCache.LBIPs.Count) LB IPs" -ForegroundColor DarkGray
                }
                catch {
                    Write-Warning "Subscription-level pre-fetch failed, falling back to per-RG: $_"
                    $subResourceCache = $null
                }

                if ($subResourceCache) {
                    # Derive RG list from pre-fetched resources (no additional API call)
                    $rgNames = @($subResourceCache | ForEach-Object {
                        if ($_.ResourceId -match '/resourceGroups/([^/]+)/') { $Matches[1] }
                    } | Select-Object -Unique)
                    $rgs = $rgNames | ForEach-Object { [PSCustomObject]@{ ResourceGroupName = $_ } }
                }
                else {
                    try {
                        $rgs = Get-AzureResourceGroupsREST -SubscriptionId $sub.SubscriptionId
                    }
                    catch {
                        Write-Warning "Failed to list RGs for $($sub.SubscriptionName): $_"
                        if ($strict) { throw "Azure: Resource-group inventory is incomplete for subscription $($sub.SubscriptionId): $_" }
                        continue
                    }
                }
                Write-Host "      Resource groups: $(@($rgs).Count)" -ForegroundColor DarkGray

                foreach ($rg in $rgs) {
                    if ($subResourceCache) {
                        # Filter from pre-fetched subscription-level data (no API call)
                        $rgPattern = "/resourceGroups/$([regex]::Escape($rg.ResourceGroupName))/"
                        $resources = @($subResourceCache | Where-Object { $_.ResourceId -match $rgPattern })
                    }
                    else {
                        try {
                            $resources = Get-AzureResourcesREST -SubscriptionId $sub.SubscriptionId -ResourceGroupName $rg.ResourceGroupName
                        }
                        catch {
                            Write-Warning "Failed to list resources in $($rg.ResourceGroupName): $_"
                            if ($strict) { throw "Azure: Resource inventory is incomplete for $($sub.SubscriptionId)/$($rg.ResourceGroupName): $_" }
                            continue
                        }
                    }
                    if (@($resources).Count -gt 0) {
                        Write-Host "      $($rg.ResourceGroupName): $(@($resources).Count) resources" -ForegroundColor DarkGray
                    }

                    foreach ($r in $resources) {
                        $ip = $null
                        if ($netDataCache) {
                            # Fast IP resolution from pre-fetched network data (no API calls)
                            switch -Wildcard ($r.ResourceType) {
                                'Microsoft.Compute/virtualMachines' {
                                    if ($netDataCache.VMIPs.ContainsKey($r.ResourceId)) { $ip = $netDataCache.VMIPs[$r.ResourceId] }
                                }
                                'Microsoft.Network/publicIPAddresses' {
                                    if ($netDataCache.PIPs.ContainsKey($r.ResourceId)) { $ip = $netDataCache.PIPs[$r.ResourceId] }
                                }
                                'Microsoft.Network/loadBalancers' {
                                    if ($netDataCache.LBIPs.ContainsKey($r.ResourceId)) { $ip = $netDataCache.LBIPs[$r.ResourceId] }
                                }
                                'Microsoft.Sql/servers' {
                                    try {
                                        $fqdn = "$($r.ResourceName).database.windows.net"
                                        $resolved = [System.Net.Dns]::GetHostAddresses($fqdn) | Select-Object -First 1
                                        if ($resolved) { $ip = $resolved.IPAddressToString }
                                    } catch { }
                                }
                                'Microsoft.Web/sites' {
                                    try {
                                        $fqdn = "$($r.ResourceName).azurewebsites.net"
                                        $resolved = [System.Net.Dns]::GetHostAddresses($fqdn) | Select-Object -First 1
                                        if ($resolved) { $ip = $resolved.IPAddressToString }
                                    } catch { }
                                }
                                default {
                                    try {
                                        $resolved = [System.Net.Dns]::GetHostAddresses($r.ResourceName) | Select-Object -First 1
                                        if ($resolved) { $ip = $resolved.IPAddressToString }
                                    } catch { }
                                }
                            }
                        }
                        else {
                            try {
                                $ip = Resolve-AzureResourceIPREST -Resource $r -SubscriptionId $sub.SubscriptionId
                            }
                            catch { }
                        }

                        $resourceMap[$r.ResourceId] = @{
                            Name           = $r.ResourceName
                            ResourceId     = $r.ResourceId
                            Type           = ($r.ResourceType -split '/')[-1]
                            FullType       = $r.ResourceType
                            State          = $r.ProvisioningState
                            HealthProperty = $null
                            IP             = $ip
                            Location       = $r.Location
                            Subscription   = $sub.SubscriptionName
                            SubId          = $sub.SubscriptionId
                            RG             = $rg.ResourceGroupName
                            Kind           = $r.Kind
                            Sku            = $r.Sku
                            Tags           = if ($r.Tags) { $r.Tags } else { '' }
                        }

                        # Check Resource Health support for this type (once per type)
                        if (-not $healthTypeSupport.ContainsKey($r.ResourceType)) {
                            $healthTestUrl = "https://management.azure.com$($r.ResourceId)/providers/Microsoft.ResourceHealth/availabilityStatuses/current?api-version=2023-07-01-preview"
                            try {
                                $healthResp = Invoke-AzureREST -Uri $healthTestUrl
                                $healthTypeSupport[$r.ResourceType] = $true

                                # Probe the response to find which property actually exists
                                if ($healthResp -and $healthResp.properties) {
                                    $props = $healthResp.properties
                                    if ($null -ne $props.availabilityState) {
                                        $healthJsonProp[$r.ResourceType] = 'availabilityState'
                                        $healthJsonValue[$r.ResourceType] = "$($props.availabilityState)"
                                    } elseif ($null -ne $props.enabled) {
                                        $healthJsonProp[$r.ResourceType] = 'enabled'
                                        $healthJsonValue[$r.ResourceType] = "$($props.enabled)"
                                    } elseif ($null -ne $props.state) {
                                        $healthJsonProp[$r.ResourceType] = 'state'
                                        $healthJsonValue[$r.ResourceType] = "$($props.state)"
                                    } elseif ($null -ne $props.provisioningState) {
                                        $healthJsonProp[$r.ResourceType] = 'provisioningState'
                                        $healthJsonValue[$r.ResourceType] = "$($props.provisioningState)"
                                    } elseif ($null -ne $props.dailyMaxActiveDevices) {
                                        $healthJsonProp[$r.ResourceType] = 'dailyMaxActiveDevices'
                                        $healthJsonValue[$r.ResourceType] = "$($props.dailyMaxActiveDevices)"
                                    }
                                    if ($healthJsonProp.ContainsKey($r.ResourceType)) {
                                        Write-Verbose "  Resource Health property for $($r.ResourceType): $($healthJsonProp[$r.ResourceType]) = $($healthJsonValue[$r.ResourceType])"
                                    }
                                }
                            }
                            catch {
                                $errMsg = "$_"
                                if ($errMsg -match 'UnsupportedResourceType|ResourceTypeNotSupported') {
                                    $healthTypeSupport[$r.ResourceType] = $false
                                    Write-Verbose "  Resource Health not supported: $($r.ResourceType)"

                                    # Look up provider's latest stable API version for the ARM fallback URL
                                    $nsParts = $r.ResourceType -split '/'
                                    $ns = $nsParts[0]
                                    $rtName = ($nsParts[1..($nsParts.Count - 1)] -join '/')
                                    if (-not $providerCache.ContainsKey($ns)) {
                                        try {
                                            $providerCache[$ns] = Invoke-AzureREST -Uri "https://management.azure.com/subscriptions/$($sub.SubscriptionId)/providers/${ns}" -ApiVersion '2021-04-01'
                                        }
                                        catch {
                                            Write-Verbose "  Could not query provider $ns for API versions: $_"
                                            $providerCache[$ns] = $null
                                        }
                                    }

                                    $provInfo = $providerCache[$ns]
                                    $apiVer = $null
                                    if ($provInfo) {
                                        $rtInfo = @($provInfo.resourceTypes | Where-Object { $_.resourceType -eq $rtName })
                                        if ($rtInfo.Count -gt 0) {
                                            $apiVersions = @($rtInfo[0].apiVersions)
                                            $stable = @($apiVersions | Where-Object { $_ -notmatch 'preview' })
                                            if ($stable.Count -gt 0)      { $apiVer = $stable[0] }
                                            elseif ($apiVersions.Count -gt 0) { $apiVer = $apiVersions[0] }
                                        }
                                    }
                                    if ($apiVer) {
                                        $healthFallbackApi[$r.ResourceType] = $apiVer
                                        Write-Verbose "  ARM fallback API version for $($r.ResourceType): $apiVer"
                                    }

                                    # Probe the ARM resource directly to find which property exists
                                    $probeApi = if ($apiVer) { $apiVer } else { '2021-04-01' }
                                    try {
                                        $armProbeUrl = "https://management.azure.com$($r.ResourceId)?api-version=$probeApi"
                                        $armResp = Invoke-AzureREST -Uri $armProbeUrl
                                        if ($armResp -and $armResp.properties) {
                                            $armProps = $armResp.properties
                                            # Check in priority order: availabilityState > enabled > state > provisioningState > dailyMaxActiveDevices
                                            if ($null -ne $armProps.availabilityState) {
                                                $healthJsonProp[$r.ResourceType] = 'availabilityState'
                                                $healthJsonValue[$r.ResourceType] = "$($armProps.availabilityState)"
                                            } elseif ($null -ne $armProps.enabled) {
                                                $healthJsonProp[$r.ResourceType] = 'enabled'
                                                $healthJsonValue[$r.ResourceType] = "$($armProps.enabled)"
                                            } elseif ($null -ne $armProps.state) {
                                                $healthJsonProp[$r.ResourceType] = 'state'
                                                $healthJsonValue[$r.ResourceType] = "$($armProps.state)"
                                            } elseif ($null -ne $armProps.provisioningState) {
                                                $healthJsonProp[$r.ResourceType] = 'provisioningState'
                                                $healthJsonValue[$r.ResourceType] = "$($armProps.provisioningState)"
                                            } elseif ($null -ne $armProps.dailyMaxActiveDevices) {
                                                $healthJsonProp[$r.ResourceType] = 'dailyMaxActiveDevices'
                                                $healthJsonValue[$r.ResourceType] = "$($armProps.dailyMaxActiveDevices)"
                                            }
                                            if ($healthJsonProp.ContainsKey($r.ResourceType)) {
                                                Write-Verbose "  ARM fallback property for $($r.ResourceType): $($healthJsonProp[$r.ResourceType]) = $($healthJsonValue[$r.ResourceType])"
                                            } else {
                                                Write-Verbose "  ARM fallback: no known health property found for $($r.ResourceType)"
                                            }
                                        }
                                    }
                                    catch {
                                        Write-Verbose "  ARM probe failed for $($r.ResourceType): $_"
                                    }
                                }
                                else {
                                    # Other error (auth, rate-limit) — assume supported
                                    $healthTypeSupport[$r.ResourceType] = $true
                                    Write-Verbose "  Resource Health check error for $($r.ResourceType) (assuming supported): $errMsg"
                                }
                            }
                        }
                    }
                }
            }
        }
        catch {
            $errDetail = "$_"
            if ($strict) { throw "Azure: Subscription/resource inventory is incomplete: $errDetail" }
            Write-Warning "Error during Azure enumeration: $errDetail"
            if ($errDetail -match 'underlying connection was closed|unexpected error occurred on a send') {
                Write-Warning "This is typically a TLS/connectivity issue on this server. Try running:"
                Write-Warning "  [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.SecurityProtocolType]::Tls12"
                Write-Warning "  Invoke-RestMethod -Uri 'https://management.azure.com/tenants?api-version=2020-01-01' -Headers @{Authorization='Bearer test'}"
                Write-Warning "If that also fails, check: .NET Framework version (4.6.2+ recommended), outbound firewall rules for management.azure.com:443, and proxy settings."
            }
        }

        Write-Host "  Total resources: $($resourceMap.Count)" -ForegroundColor DarkGray
        $unsupCount = @($healthTypeSupport.Keys | Where-Object { -not $healthTypeSupport[$_] }).Count
        $supCount = $healthTypeSupport.Count - $unsupCount
        if ($unsupCount -gt 0) {
            Write-Host "  Resource Health: $supCount/$($healthTypeSupport.Count) types supported ($unsupCount will use ARM fallback)" -ForegroundColor DarkGray
        }

        # Back-fill each resource's State with the probed health value.
        # The listing API often returns no properties block, so State is 'N/A'.
        # Health probing discovers the actual value per resource type.
        # Skip numeric-only values (e.g. dailyMaxActiveDevices=0) -- they aren't
        # meaningful health statuses for the dashboard.
        foreach ($resId in @($resourceMap.Keys)) {
            $res = $resourceMap[$resId]
            if ($healthJsonProp.ContainsKey($res.FullType)) {
                $res.HealthProperty = $healthJsonProp[$res.FullType]
            }
            if ((-not $res.State -or $res.State -eq 'N/A') -and $healthJsonValue.ContainsKey($res.FullType)) {
                $probed = $healthJsonValue[$res.FullType]
                # Only use string-based status values; skip pure numerics
                if ($probed -match '^\d+(\.\d+)?$') {
                    # Numeric property (e.g. dailyMaxActiveDevices) -- not a health status
                    Write-Verbose "  Skipping numeric health value for $($res.Name): $($res.HealthProperty) = $probed"
                }
                else {
                    $res.State = $probed
                }
            }
        }

        # ================================================================
        # Phase 2: Enumerate metrics per resource (optional)
        # ================================================================
        $enumMetrics = $true
        if ($ctx.Options -and $ctx.Options.ContainsKey('EnumMetrics')) {
            $enumMetrics = [bool]$ctx.Options.EnumMetrics
        }

        $metricsMap = @{}  # resourceId -> @( @{Name;Display;Unit;Agg;Type} )
        if ($enumMetrics) {
            Write-Host "  Enumerating metric definitions..." -ForegroundColor DarkGray
            $resIds = @($resourceMap.Keys | Sort-Object)
            $resCount = 0
            foreach ($resId in $resIds) {
                $resCount++
                $res = $resourceMap[$resId]
                Write-Progress -Activity 'Azure Metric Enumeration' `
                    -Status "$resCount / $($resIds.Count) - $($res.Name)" `
                    -PercentComplete ([Math]::Round(($resCount / $resIds.Count) * 100))
                try {
                    $defs = @()
                    $defUri = "https://management.azure.com${resId}/providers/Microsoft.Insights/metricDefinitions"
                    $defs = @(Invoke-AzureREST -Uri $defUri -ApiVersion '2024-02-01')

                    $mList = @()
                    foreach ($def in $defs) {
                        $mName = $def.name.value
                        $mDisplay = $def.name.localizedValue
                        $mUnit = "$($def.unit)"
                        $mAgg = if ($def.primaryAggregationType) { "$($def.primaryAggregationType)" } else { 'Average' }

                        # Determine if this metric is numeric (performance) or string-based (active)
                        $isNumeric = $mUnit -notin @('', 'Unspecified') -or $mAgg -in @('Average', 'Total', 'Count', 'Maximum', 'Minimum')

                        $mList += @{
                            Name        = $mName
                            DisplayName = $mDisplay
                            Unit        = $mUnit
                            Aggregation = $mAgg
                            IsNumeric   = $isNumeric
                        }
                    }
                    if ($mList.Count -gt 0) {
                        $metricsMap[$resId] = $mList
                    }
                }
                catch {
                    Write-Verbose "No metrics for $($res.Name) ($($res.FullType)): $_"
                }
            }
            Write-Progress -Activity 'Azure Metric Enumeration' -Completed
            $totalMetrics = ($metricsMap.Values | ForEach-Object { $_.Count } | Measure-Object -Sum).Sum
            Write-Host "  Metric definitions: $totalMetrics across $($metricsMap.Count) resources" -ForegroundColor DarkGray
        }

        # ================================================================
        # Phase 2.5: Validate metrics return real data
        # ================================================================
        # Azure metric definitions include ALL possible metrics for a
        # resource type, but many never populate data. Query the actual
        # metrics API with a recent timespan and drop any that return
        # empty timeseries or all-null data points.
        if ($metricsMap.Count -gt 0) {
            Write-Host "  Validating metrics have real data (querying last 24h)..." -ForegroundColor DarkGray
            $validatedTotal = 0
            $droppedTotal   = 0
            $resIdx   = 0
            $resTotal = $metricsMap.Count

            foreach ($resId in @($metricsMap.Keys)) {
                $resIdx++
                $res = $resourceMap[$resId]
                $resMets = $metricsMap[$resId]
                Write-Progress -Activity 'Validating Azure Metrics' `
                    -Status "$resIdx / $resTotal - $($res.Name)" `
                    -PercentComplete ([Math]::Round(($resIdx / $resTotal) * 100))

                $validMets = [System.Collections.Generic.List[object]]::new()

                # Batch into groups of 20 (Azure API limit per request)
                for ($batchStart = 0; $batchStart -lt $resMets.Count; $batchStart += 20) {
                    $batchEnd = [Math]::Min($batchStart + 19, $resMets.Count - 1)
                    $batch = @($resMets[$batchStart..$batchEnd])
                    $batchNames = @($batch | ForEach-Object { $_.Name }) -join ','

                    try {
                        $namesWithData = @{}
                        # Build lookup of declared aggregation per metric name
                        $declaredAgg = @{}
                        foreach ($bm in $batch) {
                            $aggField = switch ($bm.Aggregation) {
                                'Average' { 'average' }
                                'Total'   { 'total' }
                                'Count'   { 'count' }
                                'Maximum' { 'maximum' }
                                'Minimum' { 'minimum' }
                                default   { 'average' }
                            }
                            $declaredAgg[$bm.Name] = $aggField
                        }

                        # Single batched call for up to 20 metrics
                        $valUrl = "https://management.azure.com${resId}/providers/Microsoft.Insights/metrics" +
                            "?api-version=2024-02-01" +
                            "&metricnames=$([uri]::EscapeDataString($batchNames))" +
                            "&timespan=P1D&interval=PT1H" +
                            "&aggregation=Average,Total,Count,Maximum,Minimum"
                        $metricResults = @(Invoke-AzureREST -Uri $valUrl)

                        foreach ($mr in $metricResults) {
                            $mrName = $mr.name.value
                            $mrUnit = "$($mr.unit)"
                            if ($mr.timeseries -and @($mr.timeseries).Count -gt 0) {
                                $tsData = @($mr.timeseries)[0].data
                                if ($tsData -and @($tsData).Count -gt 0) {
                                    # Determine field check order: declared aggregation first, then others
                                    $prefField = if ($declaredAgg.ContainsKey($mrName)) { $declaredAgg[$mrName] } else { $null }
                                    $fieldOrder = @('average', 'total', 'maximum', 'minimum', 'count')
                                    if ($prefField) {
                                        $fieldOrder = @($prefField) + @($fieldOrder | Where-Object { $_ -ne $prefField })
                                    }

                                    # Walk backwards to find most recent data point with a numeric value
                                    for ($di = @($tsData).Count - 1; $di -ge 0; $di--) {
                                        $dp = @($tsData)[$di]
                                        $val = $null
                                        $foundField = $null
                                        foreach ($fld in $fieldOrder) {
                                            if ($null -ne $dp.$fld) {
                                                $testVal = $dp.$fld
                                                if ($testVal -is [double] -or $testVal -is [int] -or $testVal -is [long] -or $testVal -is [decimal] -or $testVal -is [float] -or $testVal -is [single]) {
                                                    $val = $testVal
                                                    $foundField = $fld
                                                    break
                                                }
                                            }
                                        }
                                        if ($null -ne $val) {
                                            $namesWithData[$mrName] = @{
                                                Value     = $val
                                                Timestamp = "$($dp.timeStamp)"
                                                Unit      = $mrUnit
                                                DataField = $foundField
                                            }
                                            break
                                        }
                                    }
                                }
                            }
                        }

                        foreach ($bm in $batch) {
                            if ($namesWithData.ContainsKey($bm.Name)) {
                                $valInfo = $namesWithData[$bm.Name]
                                $bm['LastValue']     = $valInfo.Value
                                $bm['LastTimestamp']  = $valInfo.Timestamp
                                if ($valInfo.Unit) { $bm['Unit'] = $valInfo.Unit }
                                if ($valInfo.DataField) { $bm['DataField'] = $valInfo.DataField }
                                $validMets.Add($bm)
                            }
                        }
                    }
                    catch {
                        # API error on entire batch — skip; only confirmed-numeric metrics pass
                        Write-Verbose "Metric validation failed for batch on $($res.Name): $_"
                    }
                }

                $dropped = $resMets.Count - $validMets.Count
                $droppedTotal += $dropped
                if ($validMets.Count -gt 0) {
                    $metricsMap[$resId] = @($validMets)
                    $validatedTotal += $validMets.Count
                }
                else {
                    $metricsMap.Remove($resId)
                }
                if ($dropped -gt 0) {
                    Write-Verbose "  $($res.Name): $($validMets.Count)/$($resMets.Count) metrics have data ($dropped dropped)"
                }
            }

            Write-Progress -Activity 'Validating Azure Metrics' -Completed
            Write-Host "  Validated: $validatedTotal metrics with data, $droppedTotal dropped (no data in 24h)" -ForegroundColor DarkGray
        }

        # ================================================================
        # Phase 2.6: Strict validation — verify WUG poll URL returns data
        # ================================================================
        # WUG polls performance monitors every 10 minutes. Validate using the
        # EXACT URL pattern WUG will use: PT1H timespan, PT1H interval (returns
        # 1 aggregated data point over the last hour). This wider window is more
        # resilient than PT10M for resources with sporadic or low-frequency metrics.
        # The metric must have $.value[0].timeseries[0].data[0].{field} as a numeric
        # value. Query with the SINGLE aggregation type (not all 5) because Azure
        # omits the field when only one is requested and there's no data.
        if ($metricsMap.Count -gt 0) {
            Write-Host "  Live-probing metrics (verifying WUG poll pattern with ${metricsTimespan} window)..." -ForegroundColor DarkGray
            $liveDropped = 0
            $liveKept    = 0
            $resIdx   = 0
            $resTotal = $metricsMap.Count

            foreach ($resId in @($metricsMap.Keys)) {
                $resIdx++
                $res = $resourceMap[$resId]
                $resMets = $metricsMap[$resId]
                Write-Progress -Activity 'Live-probing metrics' `
                    -Status "$resIdx / $resTotal - $($res.Name)" `
                    -PercentComplete ([Math]::Round(($resIdx / $resTotal) * 100))

                $confirmedMets = [System.Collections.Generic.List[object]]::new()
                $resDropped = [System.Collections.Generic.List[string]]::new()

                # Group metrics by their aggregation type so we can batch per-aggregation
                $aggGroups = @{}  # aggType -> list of metrics
                foreach ($bm in $resMets) {
                    $aggType = if ($bm.ContainsKey('DataField') -and $bm.DataField) {
                        switch ($bm.DataField) {
                            'average' { 'Average' }
                            'total'   { 'Total' }
                            'count'   { 'Count' }
                            'maximum' { 'Maximum' }
                            'minimum' { 'Minimum' }
                            default   { 'Average' }
                        }
                    } else { 'Average' }
                    if (-not $aggGroups.ContainsKey($aggType)) {
                        $aggGroups[$aggType] = [System.Collections.Generic.List[object]]::new()
                    }
                    $aggGroups[$aggType].Add($bm)
                }

                foreach ($aggType in $aggGroups.Keys) {
                    $aggMets = $aggGroups[$aggType]

                    # Batch into groups of 20 (Azure API limit)
                    for ($batchStart = 0; $batchStart -lt $aggMets.Count; $batchStart += 20) {
                        $batchEnd = [Math]::Min($batchStart + 19, $aggMets.Count - 1)
                        $batch = @($aggMets[$batchStart..$batchEnd])
                        $batchNames = @($batch | ForEach-Object { $_.Name }) -join ','

                        try {
                            # Query with EXACT WUG poll pattern: configurable window + interval, single aggregation.
                            # Returns 1 aggregated bucket. Wider windows (P7D) catch idle resources.
                            $probeUrl = "https://management.azure.com${resId}/providers/Microsoft.Insights/metrics" +
                                "?api-version=2024-02-01" +
                                "&metricnames=$([uri]::EscapeDataString($batchNames))" +
                                "&timespan=${metricsTimespan}&interval=${metricsTimespan}" +
                                "&aggregation=$aggType"
                            $probeResults = @(Invoke-AzureREST -Uri $probeUrl)

                            $passedProbe = @{}
                            foreach ($mr in $probeResults) {
                                $mrName = $mr.name.value
                                if ($mr.timeseries -and @($mr.timeseries).Count -gt 0) {
                                    $tsData = @($mr.timeseries)[0].data
                                    if ($tsData -and @($tsData).Count -gt 0) {
                                        $matchedMet = $batch | Where-Object { $_.Name -eq $mrName } | Select-Object -First 1
                                        $targetField = if ($matchedMet -and $matchedMet.ContainsKey('DataField')) { $matchedMet.DataField } else { $null }
                                        if ($targetField) {
                                            $dp0 = @($tsData)[0]
                                            # Verify field explicitly exists on the object
                                            $fieldExists = $dp0.PSObject.Properties.Name -contains $targetField
                                            if ($fieldExists) {
                                                $testVal = $dp0.$targetField
                                                if ($null -ne $testVal -and ($testVal -is [double] -or $testVal -is [int] -or $testVal -is [long] -or $testVal -is [decimal] -or $testVal -is [float] -or $testVal -is [single])) {
                                                    $passedProbe[$mrName] = $true
                                                }
                                            }
                                        }
                                    }
                                }
                            }

                            foreach ($bm in $batch) {
                                if ($passedProbe.ContainsKey($bm.Name)) {
                                    $confirmedMets.Add($bm)
                                } else {
                                    $resDropped.Add("$($bm.DisplayName) [$aggType -> $($bm.DataField)]")
                                }
                            }
                        }
                        catch {
                            Write-Verbose "  Probe failed for batch on $($res.Name) ($aggType): $_"
                            # On error, keep metrics (benefit of the doubt)
                            foreach ($bm in $batch) {
                                $confirmedMets.Add($bm)
                            }
                        }
                    }
                }

                $dropped = $resMets.Count - $confirmedMets.Count
                $liveDropped += $dropped
                $liveKept += $confirmedMets.Count
                if ($confirmedMets.Count -gt 0) {
                    $metricsMap[$resId] = @($confirmedMets)
                } else {
                    $metricsMap.Remove($resId)
                }
                # Per-resource summary
                if ($dropped -gt 0) {
                    Write-Host "    $($res.Name): $($confirmedMets.Count)/$($resMets.Count) passed ($dropped dropped)" -ForegroundColor DarkYellow
                    foreach ($dName in $resDropped) {
                        Write-Host "      DROPPED: $dName" -ForegroundColor DarkGray
                    }
                } else {
                    Write-Verbose "  $($res.Name): $($confirmedMets.Count)/$($resMets.Count) all passed"
                }
            }

            Write-Progress -Activity 'Live-probing metrics' -Completed
            Write-Host "  Live probe: $liveKept confirmed, $liveDropped dropped (WUG poll pattern returned no data)" -ForegroundColor DarkGray
        }

        # ================================================================
        # Phase 3: Build discovery plan
        # ================================================================
        $baseAttrs = @{
            'Vendor'                         = 'Azure'
            'DiscoveryHelper.Azure'          = 'true'
            'DiscoveryHelper.Azure.LastRun'  = (Get-Date).ToUniversalTime().ToString('o')
        }

        foreach ($resId in @($resourceMap.Keys | Sort-Object)) {
            $res = $resourceMap[$resId]
            $resName = $res.Name

            $resAttrs = $baseAttrs.Clone()
            $shortType = ($res.FullType -split '/')[-1]

            # WUG-standard attribute names (spaces, not dots)
            $resAttrs['Azure Subscription ID'] = $res.SubId
            $resAttrs['Azure Resource Group']   = $res.RG
            $resAttrs['Azure Location']         = $res.Location
            $resAttrs['Cloud Type']             = $shortType
            $resAttrs['ComputedDisplayName']    = $resName
            $resAttrs['HostName']               = $resName

            # SYS attributes used by Cloud Resource Monitor
            $resAttrs['SYS:AzureResourceID']   = $resId
            $resAttrs['SYS:CloudResourceID']   = "AzureRM/$($res.Location)/$shortType/$($res.RG){$($res.SubId)}/$resName"

            # Extra discovery-specific attributes (dot-prefixed)
            if ($res.State)          { $resAttrs['Azure.State'] = $res.State }
            if ($res.HealthProperty) { $resAttrs['Azure.HealthProperty'] = $res.HealthProperty }
            if ($res.IP)             { $resAttrs['Azure.IPAddress'] = $res.IP }
            if ($res.Kind)           { $resAttrs['Azure.Kind'] = $res.Kind }
            if ($res.Sku)            { $resAttrs['Azure.Sku']  = $res.Sku }
            if ($res.Tags)  { $resAttrs['Azure.Tags'] = $res.Tags }

            # Collect available metric names as an attribute for the device
            $resMetrics = @()
            if ($metricsMap.ContainsKey($resId)) {
                $resMetrics = $metricsMap[$resId]
                $resAttrs['Azure.MetricCount'] = "$($resMetrics.Count)"
                $metricNames = @($resMetrics | ForEach-Object { $_.DisplayName }) -join '; '
                if ($metricNames.Length -gt 4000) { $metricNames = $metricNames.Substring(0, 4000) + '...' }
                $resAttrs['Azure.AvailableMetrics'] = $metricNames
            }

            # --- Active monitor: REST API Resource Health check ---
            # Per-device REST API Active Monitor that queries Azure for resource liveness.
            # Uses the device's REST API credential (OAuth2 client_credentials) for auth.
            # Down condition: HTTP error codes OR JSONPath comparison.
            # ComparisonList uses WUG internal format: JsonPathQuery/AttributeType/ComparisonType
            # AttributeType 1 = String, ComparisonType 3 = DoesNotContain.
            # Property is probed during discovery: availabilityState > enabled > state > provisioningState > dailyMaxActiveDevices.
            # If no property was found during probing, fall back to provisioningState.
            if ($healthTypeSupport.ContainsKey($res.FullType) -and -not $healthTypeSupport[$res.FullType]) {
                # ARM resource-exists fallback
                $fallbackApi = '2021-04-01'
                if ($healthFallbackApi.ContainsKey($res.FullType)) {
                    $fallbackApi = $healthFallbackApi[$res.FullType]
                }
                $healthUrl = "https://management.azure.com${resId}?api-version=$fallbackApi"
                $armProp = if ($healthJsonProp.ContainsKey($res.FullType)) { $healthJsonProp[$res.FullType] } else { 'provisioningState' }
                # Use the ACTUAL observed value from the ARM probe as the "healthy" baseline.
                # This handles resource-specific values like 'Enabled' (smartDetectorAlertRules.state)
                # vs 'Active' (other .state), 'Succeeded' (provisioningState), etc.
                $armSuccessValue = if ($healthJsonValue.ContainsKey($res.FullType)) {
                    $healthJsonValue[$res.FullType]
                } else {
                    # Fallback for unprobed resources
                    switch ($armProp) {
                        'provisioningState' { 'Succeeded' }
                        'enabled'           { 'true' }
                        'state'             { 'Active' }
                        'availabilityState' { 'Available' }
                        default             { $null }
                    }
                }
                if ($armSuccessValue) {
                    # Down if property Does Not Contain the healthy value (AT:1=String, CT:3=DoesNotContain)
                    $healthCompare = "[{`"JsonPathQuery`":`"['properties']['$armProp']`",`"AttributeType`":1,`"ComparisonType`":3,`"CompareValue`":`"$armSuccessValue`"}]"
                } else {
                    # Numeric or unknown property — fall back to IsNotNull (AT:3, CT:14)
                    $healthCompare = "[{`"JsonPathQuery`":`"['properties']['$armProp']`",`"AttributeType`":3,`"ComparisonType`":14}]"
                }
            }
            else {
                # Resource Health endpoint (supported type)
                # Down condition: availabilityState does not contain "Available" OR contains "Unknown"
                # AttributeType 1 = String, ComparisonType 3 = DoesNotContain, ComparisonType 2 = Contains
                $healthUrl = "https://management.azure.com$resId/providers/Microsoft.ResourceHealth/availabilityStatuses/current?api-version=2023-07-01-preview"
                $rhProp = if ($healthJsonProp.ContainsKey($res.FullType)) { $healthJsonProp[$res.FullType] } else { 'availabilityState' }
                $healthCompare = "[{`"JsonPathQuery`":`"['properties']['$rhProp']`",`"AttributeType`":1,`"ComparisonType`":3,`"CompareValue`":`"Available`"},{`"JsonPathQuery`":`"['properties']['$rhProp']`",`"AttributeType`":1,`"ComparisonType`":2,`"CompareValue`":`"Unknown`"}]"
            }
            $items += New-DiscoveredItem `
                -Name "Azure Health - $resName" `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams @{
                    RestApiUrl                    = $healthUrl
                    RestApiMethod                 = 'GET'
                    RestApiTimeoutMs              = 15000
                    RestApiUseAnonymous           = '0'
                    RestApiComparisonList         = $healthCompare
                    RestApiDownIfResponseCodeIsIn = '[401,403,404,500,502,503]'
                } `
                -UniqueKey "Azure:$($res.SubId):${resName}:active:health" `
                -Attributes $resAttrs `
                -Tags @('azure', $res.Type, $resName, $res.Location)

            # --- Performance monitors: one per validated metric ---
            # Uses REST API performance monitor type with Azure Metrics API URL + JSONPath.
            # The device's REST API credential (OAuth2 client_credentials) handles auth.
            # JSONPath uses the actual aggregation field discovered during validation
            # (e.g. average, total, maximum) — WUG uses $.value[0].timeseries[0].data[0].{field}
            # Only metrics with a confirmed numeric DataField are included.
            if ($resMetrics.Count -gt 0) {
                foreach ($m in $resMetrics) {
                    $mName = $m.Name
                    $mDisplay = $m.DisplayName

                    # Only create monitors for metrics where validation confirmed a
                    # specific aggregation field returned a numeric value.
                    if (-not ($m.ContainsKey('DataField') -and $m.DataField)) {
                        Write-Verbose "Skipping metric '$mDisplay' on $resName — no confirmed numeric data field"
                        continue
                    }
                    $jsonField = $m.DataField

                    # Map the data field back to the Azure API aggregation parameter name
                    $urlAgg = switch ($jsonField) {
                        'average' { 'Average' }
                        'total'   { 'Total' }
                        'count'   { 'Count' }
                        'maximum' { 'Maximum' }
                        'minimum' { 'Minimum' }
                        default   { 'Average' }
                    }

                    # Build Azure Metrics API URL — configurable timespan/interval returns
                    # 1 aggregated bucket.  Wider windows (P7D) make polling resilient to idle
                    # resources / sparse metrics.  WUG polls periodically; each poll gets the
                    # window aggregated into a single data point so JSONPath $.data[0] always
                    # hits as long as the metric had ANY data in the window.
                    $metricUrl = "https://management.azure.com${resId}/providers/Microsoft.Insights/metrics" +
                        "?api-version=2024-02-01" +
                        "&metricnames=$([uri]::EscapeDataString($mName))" +
                        "&timespan=${metricsTimespan}&interval=${metricsTimespan}" +
                        "&aggregation=$urlAgg"

                    # JSONPath: $.value[0].timeseries[0].data[0].{field}
                    $jsonPath = "`$.value[0].timeseries[0].data[0].$jsonField"

                    $mParams = @{
                        RestApiUrl                = $metricUrl
                        RestApiJsonPath           = $jsonPath
                        RestApiHttpMethod         = 'GET'
                        RestApiHttpTimeoutMs      = '15000'
                        RestApiUseAnonymousAccess = '0'
                        # Metadata (excluded from WUG API calls, used by dashboards)
                        _MetricName               = $mName
                        _MetricDisplayName        = $mDisplay
                        _Aggregation              = $urlAgg
                        _JsonField                = $jsonField
                    }
                    if ($m.ContainsKey('LastValue'))    { $mParams['LastValue']     = $m.LastValue }
                    if ($m.ContainsKey('LastTimestamp')) { $mParams['LastTimestamp']  = $m.LastTimestamp }
                    if ($m.ContainsKey('Unit'))         { $mParams['MetricUnit']     = $m.Unit }

                    $items += New-DiscoveredItem `
                        -Name "$mDisplay - $resName ($($res.Type))" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams $mParams `
                        -UniqueKey "Azure:$($res.SubId):${resName}:perf:$mName" `
                        -Attributes $resAttrs `
                        -Tags @('azure', $res.Type, $resName, $mName, $res.Location)
                }
            }
        }

        # ================================================================
        # Phase 4: Billing monitors — discover Azure Budgets per subscription
        # ================================================================
        # Azure Budgets API (GET) returns currentSpend, forecastSpend, and
        # the budget limit — all clean numeric values extractable via JSONPath.
        # Requires a Budget to exist (created in portal or via API).
        Write-Host "  Discovering Azure Budgets for billing monitors..." -ForegroundColor DarkGray
            $budgetCount = 0

            foreach ($sub in $subscriptions) {
                $subId = $sub.SubscriptionId
                $subName = $sub.SubscriptionName

                try {
                    $budgetsUrl = "https://management.azure.com/subscriptions/${subId}/providers/Microsoft.Consumption/budgets?api-version=2024-08-01"
                    $budgets = @(Invoke-AzureREST -Uri $budgetsUrl)
                }
                catch {
                    Write-Verbose "Could not query budgets for subscription ${subName}: $_"
                    continue
                }

                foreach ($budget in $budgets) {
                    $budgetName = $budget.name
                    if (-not $budgetName) { continue }
                    $budgetCount++
                    Write-Verbose "  Found budget '$budgetName' in subscription '$subName'"

                    $budgetUrl = "https://management.azure.com/subscriptions/${subId}/providers/Microsoft.Consumption/budgets/$([uri]::EscapeDataString($budgetName))?api-version=2024-08-01"

                    # Build device-compatible attributes so the billing monitors group
                    # under a subscription-level device in the plan.
                    $billingDeviceName = "Azure Budget - $budgetName"
                    $billingAttrs = $baseAttrs.Clone()
                    $billingAttrs['Azure Subscription']    = $subName
                    $billingAttrs['Azure Subscription ID'] = $subId
                    $billingAttrs['Azure Resource Group']   = ''
                    $billingAttrs['Azure Location']         = 'global'
                    $billingAttrs['Azure Budget Name']      = $budgetName
                    $billingAttrs['Cloud Type']             = 'budget'
                    $billingAttrs['ComputedDisplayName']    = $billingDeviceName
                    $billingAttrs['HostName']               = $billingDeviceName

                    # Monitor 1: Current month-to-date spend
                    $items += New-DiscoveredItem `
                        -Name "Azure Billing - Current Spend - $budgetName ($subName)" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                = $budgetUrl
                            RestApiJsonPath           = '$.properties.currentSpend.amount'
                            RestApiHttpMethod         = 'GET'
                            RestApiHttpTimeoutMs      = '15000'
                            RestApiUseAnonymousAccess = '0'
                            _MetricName               = 'CurrentSpend'
                            _MetricDisplayName        = "Current Spend - $budgetName"
                            _Aggregation              = 'Total'
                            _JsonField                = 'amount'
                        } `
                        -UniqueKey "Azure:${subId}:billing:${budgetName}:currentSpend" `
                        -Attributes $billingAttrs `
                        -Tags @('azure', 'billing', $subName, $budgetName, 'currentSpend')

                    # Monitor 2: Budget limit amount
                    $items += New-DiscoveredItem `
                        -Name "Azure Billing - Budget Limit - $budgetName ($subName)" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                = $budgetUrl
                            RestApiJsonPath           = '$.properties.amount'
                            RestApiHttpMethod         = 'GET'
                            RestApiHttpTimeoutMs      = '15000'
                            RestApiUseAnonymousAccess = '0'
                            _MetricName               = 'BudgetLimit'
                            _MetricDisplayName        = "Budget Limit - $budgetName"
                            _Aggregation              = 'Total'
                            _JsonField                = 'amount'
                        } `
                        -UniqueKey "Azure:${subId}:billing:${budgetName}:budgetLimit" `
                        -Attributes $billingAttrs `
                        -Tags @('azure', 'billing', $subName, $budgetName, 'budgetLimit')

                    # Monitor 3: Forecasted spend (may be null if Azure hasn't computed it yet)
                    $items += New-DiscoveredItem `
                        -Name "Azure Billing - Forecast Spend - $budgetName ($subName)" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                = $budgetUrl
                            RestApiJsonPath           = '$.properties.forecastSpend.amount'
                            RestApiHttpMethod         = 'GET'
                            RestApiHttpTimeoutMs      = '15000'
                            RestApiUseAnonymousAccess = '0'
                            _MetricName               = 'ForecastSpend'
                            _MetricDisplayName        = "Forecast Spend - $budgetName"
                            _Aggregation              = 'Total'
                            _JsonField                = 'amount'
                        } `
                        -UniqueKey "Azure:${subId}:billing:${budgetName}:forecastSpend" `
                        -Attributes $billingAttrs `
                        -Tags @('azure', 'billing', $subName, $budgetName, 'forecastSpend')
                }
            }

            if ($budgetCount -gt 0) {
                Write-Host "  Discovered $budgetCount budget(s) ($($budgetCount * 3) billing monitors)" -ForegroundColor DarkGray
            }

        $secret = $null; $tenantId = $null; $appId = $null
        return $items
    }

# ==============================================================================
# Export-AzureDiscoveryDashboardHtml
# ==============================================================================
function Export-AzureDiscoveryDashboardHtml {
    <#
    .SYNOPSIS
        Generates an Azure dashboard HTML file from resource data.
    .DESCRIPTION
        Reads the Azure dashboard template, injects column definitions
        and row data as JSON, and writes the final HTML to OutputPath.
    .PARAMETER DashboardData
        Array of PSCustomObject rows from Get-AzureDashboard.
    .PARAMETER OutputPath
        File path for the generated HTML.
    .PARAMETER ReportTitle
        Dashboard title shown in header and browser tab.
    .PARAMETER TemplatePath
        Path to Azure-Dashboard-Template.html.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$DashboardData,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$ReportTitle = 'Azure Dashboard',
        [string]$TemplatePath
    )

    if (-not $TemplatePath) {
        $TemplatePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'azure\\Azure-Dashboard-Template.html'
    }
    if (-not (Test-Path $TemplatePath)) {
        Write-Error "Template not found: $TemplatePath"
        return
    }

    $firstObj = $DashboardData | Select-Object -First 1
    $columns = @()
    foreach ($prop in $firstObj.PSObject.Properties) {
        $col = @{
            field      = $prop.Name
            title      = ($prop.Name -creplace '(?<=[a-z])([A-Z])', ' $1').Trim()
            sortable   = $true
            searchable = $true
        }
        if ($prop.Name -eq 'ProvisioningState') { $col.formatter = 'formatState' }
        $columns += $col
    }

    $columnsJson = $columns | ConvertTo-Json -Depth 5 -Compress
    $dataJson    = ConvertTo-Json -InputObject @($DashboardData) -Depth 5 -Compress

    $tableConfig = @"
        columns: $columnsJson,
        data: $dataJson
"@

    $html = Get-Content -Path $TemplatePath -Raw
    $html = $html -replace 'replaceThisHere', $tableConfig
    $html = $html -replace 'ReplaceYourReportNameHere', $ReportTitle
    $html = $html -replace 'ReplaceUpdateTimeHere', (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')

    $parentDir = Split-Path $OutputPath -Parent
    if ($parentDir -and -not (Test-Path $parentDir)) {
        New-Item -ItemType Directory -Path $parentDir -Force | Out-Null
    }
    Set-Content -Path $OutputPath -Value $html -Encoding UTF8
    Write-Verbose "Dashboard written to: $OutputPath"
    return $OutputPath
}

# SIG # Begin signature block
# MIImYwYJKoZIhvcNAQcCoIImVDCCJlACAQExCzAJBgUrDgMCGgUAMGkGCisGAQQB
# gjcCAQSgWzBZMDQGCisGAQQBgjcCAR4wJgIDAQAABBAfzDtgWUsITrck0sYpfvNR
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQUy5lGfgZf1FYAajwgJ7riCKu6
# ds6ggh+aMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
# AQwFADBlMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYD
# VQQLExB3d3cuZGlnaWNlcnQuY29tMSQwIgYDVQQDExtEaWdpQ2VydCBBc3N1cmVk
# IElEIFJvb3QgQ0EwHhcNMjIwODAxMDAwMDAwWhcNMzExMTA5MjM1OTU5WjBiMQsw
# CQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cu
# ZGlnaWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3QgRzQw
# ggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC/5pBzaN675F1KPDAiMGkz
# 7MKnJS7JIT3yithZwuEppz1Yq3aaza57G4QNxDAf8xukOBbrVsaXbR2rsnnyyhHS
# 5F/WBTxSD1Ifxp4VpX6+n6lXFllVcq9ok3DCsrp1mWpzMpTREEQQLt+C8weE5nQ7
# bXHiLQwb7iDVySAdYyktzuxeTsiT+CFhmzTrBcZe7FsavOvJz82sNEBfsXpm7nfI
# SKhmV1efVFiODCu3T6cw2Vbuyntd463JT17lNecxy9qTXtyOj4DatpGYQJB5w3jH
# trHEtWoYOAMQjdjUN6QuBX2I9YI+EJFwq1WCQTLX2wRzKm6RAXwhTNS8rhsDdV14
# Ztk6MUSaM0C/CNdaSaTC5qmgZ92kJ7yhTzm1EVgX9yRcRo9k98FpiHaYdj1ZXUJ2
# h4mXaXpI8OCiEhtmmnTK3kse5w5jrubU75KSOp493ADkRSWJtppEGSt+wJS00mFt
# 6zPZxd9LBADMfRyVw4/3IbKyEbe7f/LVjHAsQWCqsWMYRJUadmJ+9oCw++hkpjPR
# iQfhvbfmQ6QYuKZ3AeEPlAwhHbJUKSWJbOUOUlFHdL4mrLZBdd56rF+NP8m800ER
# ElvlEFDrMcXKchYiCd98THU/Y+whX8QgUWtvsauGi0/C1kVfnSD8oR7FwI+isX4K
# Jpn15GkvmB0t9dmpsh3lGwIDAQABo4IBOjCCATYwDwYDVR0TAQH/BAUwAwEB/zAd
# BgNVHQ4EFgQU7NfjgtJxXWRM3y5nP+e6mK4cD08wHwYDVR0jBBgwFoAUReuir/SS
# y4IxLVGLp6chnfNtyA8wDgYDVR0PAQH/BAQDAgGGMHkGCCsGAQUFBwEBBG0wazAk
# BggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEMGCCsGAQUFBzAC
# hjdodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRBc3N1cmVkSURS
# b290Q0EuY3J0MEUGA1UdHwQ+MDwwOqA4oDaGNGh0dHA6Ly9jcmwzLmRpZ2ljZXJ0
# LmNvbS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcmwwEQYDVR0gBAowCDAGBgRV
# HSAAMA0GCSqGSIb3DQEBDAUAA4IBAQBwoL9DXFXnOF+go3QbPbYW1/e/Vwe9mqyh
# hyzshV6pGrsi+IcaaVQi7aSId229GhT0E0p6Ly23OO/0/4C5+KH38nLeJLxSA8hO
# 0Cre+i1Wz/n096wwepqLsl7Uz9FDRJtDIeuWcqFItJnLnU+nBgMTdydE1Od/6Fmo
# 8L8vC6bp8jQ87PcDx4eo0kxAGTVGamlUsLihVo7spNU96LHc/RzY9HdaXFSMb++h
# UD38dglohJ9vytsgjTVgHAIDyyCwrFigDkBjxZgiwbJZ9VVrzyerbHbObyMt9H5x
# aiNrIv8SuFQtJ37YOtnwtoeW/VvRXKwYw02fc7cBqZ9Xql4o4rmUMIIGGjCCBAKg
# AwIBAgIQYh1tDFIBnjuQeRUgiSEcCjANBgkqhkiG9w0BAQwFADBWMQswCQYDVQQG
# EwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMS0wKwYDVQQDEyRTZWN0aWdv
# IFB1YmxpYyBDb2RlIFNpZ25pbmcgUm9vdCBSNDYwHhcNMjEwMzIyMDAwMDAwWhcN
# MzYwMzIxMjM1OTU5WjBUMQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2VjdGlnbyBM
# aW1pdGVkMSswKQYDVQQDEyJTZWN0aWdvIFB1YmxpYyBDb2RlIFNpZ25pbmcgQ0Eg
# UjM2MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAmyudU/o1P45gBkNq
# wM/1f/bIU1MYyM7TbH78WAeVF3llMwsRHgBGRmxDeEDIArCS2VCoVk4Y/8j6stIk
# mYV5Gej4NgNjVQ4BYoDjGMwdjioXan1hlaGFt4Wk9vT0k2oWJMJjL9G//N523hAm
# 4jF4UjrW2pvv9+hdPX8tbbAfI3v0VdJiJPFy/7XwiunD7mBxNtecM6ytIdUlh08T
# 2z7mJEXZD9OWcJkZk5wDuf2q52PN43jc4T9OkoXZ0arWZVeffvMr/iiIROSCzKoD
# mWABDRzV/UiQ5vqsaeFaqQdzFf4ed8peNWh1OaZXnYvZQgWx/SXiJDRSAolRzZEZ
# quE6cbcH747FHncs/Kzcn0Ccv2jrOW+LPmnOyB+tAfiWu01TPhCr9VrkxsHC5qFN
# xaThTG5j4/Kc+ODD2dX/fmBECELcvzUHf9shoFvrn35XGf2RPaNTO2uSZ6n9otv7
# jElspkfK9qEATHZcodp+R4q2OIypxR//YEb3fkDn3UayWW9bAgMBAAGjggFkMIIB
# YDAfBgNVHSMEGDAWgBQy65Ka/zWWSC8oQEJwIDaRXBeF5jAdBgNVHQ4EFgQUDyrL
# IIcouOxvSK4rVKYpqhekzQwwDgYDVR0PAQH/BAQDAgGGMBIGA1UdEwEB/wQIMAYB
# Af8CAQAwEwYDVR0lBAwwCgYIKwYBBQUHAwMwGwYDVR0gBBQwEjAGBgRVHSAAMAgG
# BmeBDAEEATBLBgNVHR8ERDBCMECgPqA8hjpodHRwOi8vY3JsLnNlY3RpZ28uY29t
# L1NlY3RpZ29QdWJsaWNDb2RlU2lnbmluZ1Jvb3RSNDYuY3JsMHsGCCsGAQUFBwEB
# BG8wbTBGBggrBgEFBQcwAoY6aHR0cDovL2NydC5zZWN0aWdvLmNvbS9TZWN0aWdv
# UHVibGljQ29kZVNpZ25pbmdSb290UjQ2LnA3YzAjBggrBgEFBQcwAYYXaHR0cDov
# L29jc3Auc2VjdGlnby5jb20wDQYJKoZIhvcNAQEMBQADggIBAAb/guF3YzZue6EV
# IJsT/wT+mHVEYcNWlXHRkT+FoetAQLHI1uBy/YXKZDk8+Y1LoNqHrp22AKMGxQtg
# CivnDHFyAQ9GXTmlk7MjcgQbDCx6mn7yIawsppWkvfPkKaAQsiqaT9DnMWBHVNIa
# bGqgQSGTrQWo43MOfsPynhbz2Hyxf5XWKZpRvr3dMapandPfYgoZ8iDL2OR3sYzt
# gJrbG6VZ9DoTXFm1g0Rf97Aaen1l4c+w3DC+IkwFkvjFV3jS49ZSc4lShKK6BrPT
# JYs4NG1DGzmpToTnwoqZ8fAmi2XlZnuchC4NPSZaPATHvNIzt+z1PHo35D/f7j2p
# O1S8BCysQDHCbM5Mnomnq5aYcKCsdbh0czchOm8bkinLrYrKpii+Tk7pwL7TjRKL
# Xkomm5D1Umds++pip8wH2cQpf93at3VDcOK4N7EwoIJB0kak6pSzEu4I64U6gZs7
# tS/dGNSljf2OSSnRr7KWzq03zl8l75jy+hOds9TWSenLbjBQUGR96cFr6lEUfAIE
# HVC1L68Y1GGxx4/eRI82ut83axHMViw1+sVpbPxg51Tbnio1lB93079WPFnYaOvf
# GAA0e0zcfF/M9gXr+korwQTh2Prqooq2bYNMvUoUKD85gnJ+t0smrWrb8dee2CvY
# ZXD5laGtaAxOfy/VKNmwuWuAh9kcMIIGPjCCBKagAwIBAgIQB5zg5NEUf4XNOXPP
# di036zANBgkqhkiG9w0BAQwFADBUMQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2Vj
# dGlnbyBMaW1pdGVkMSswKQYDVQQDEyJTZWN0aWdvIFB1YmxpYyBDb2RlIFNpZ25p
# bmcgQ0EgUjM2MB4XDTI2MDIwOTAwMDAwMFoXDTI5MDQyMTIzNTk1OVowVTELMAkG
# A1UEBhMCVVMxFDASBgNVBAgMC0Nvbm5lY3RpY3V0MRcwFQYDVQQKDA5KYXNvbiBB
# bGJlcmlubzEXMBUGA1UEAwwOSmFzb24gQWxiZXJpbm8wggIiMA0GCSqGSIb3DQEB
# AQUAA4ICDwAwggIKAoICAQDzemjeAdcmFpCOW+UwY9yNFVf6XhE6x2+hGOARxsbf
# AKfnk/lqRKSchLUWD8RJjSS9wN/AZIO5sMzxN/9TSue9GQQrgY0gJ+JkgyICLl2Z
# 78gTvVtTkLOXeuzJSS1ABLn5dfLTq90k9Q3jvYEo0EgBOTapdEA8T55vdzmQaJ/h
# c9wphPs9zMAHtoeCnbUQJwqsDPv1e4gXW8PiTsaJacfu0VYxsj66ExDSBt6Xv4Sr
# z2+dNZX/LgQAAy3Y2a+YqfLyFm3/Oe2MNQbtdJ1SOx1t3hPApef/3da4mx5c080C
# 37bVvpPg2hbCmQQS+epeGAJSFUbKzohNZHR2GMeiBqxAPNPUe/k2QPQ8xqshYr/a
# piQGy+Hw8HrQ3siKvjs7c9S7xHcvEXHdCQWPieEtHgxBSAN19DfFXC3gMGmym/QI
# 7pSl8FHqgiS7ze/QifdFE2W9viPrWpo9HZ/iCjBLCeL+BoMe9rMRa/ful84qHbU4
# OS7n9sXevj4YWpjsRdqcfSzm4QSyxDMkbAh2SM1WThSrvQaR0B+7nxgfkmvNE5Yt
# P+ixMp/fmzGFotrbZ+pSzj04VzIkGqKEVKuqtrt/heEmj5cVRSyOziVTIWq+p1uo
# 6AbxC0yT5gDUjIw0kRQ3x0QnRm2bC/5HhCyTcvo2XLRelb8UBIxTPP22s7uqmIaw
# OwIDAQABo4IBiTCCAYUwHwYDVR0jBBgwFoAUDyrLIIcouOxvSK4rVKYpqhekzQww
# HQYDVR0OBBYEFOmBdKNA+QFYSh21aHK/BmkiAYmwMA4GA1UdDwEB/wQEAwIHgDAM
# BgNVHRMBAf8EAjAAMBMGA1UdJQQMMAoGCCsGAQUFBwMDMEoGA1UdIARDMEEwNQYM
# KwYBBAGyMQECAQMCMCUwIwYIKwYBBQUHAgEWF2h0dHBzOi8vc2VjdGlnby5jb20v
# Q1BTMAgGBmeBDAEEATBJBgNVHR8EQjBAMD6gPKA6hjhodHRwOi8vY3JsLnNlY3Rp
# Z28uY29tL1NlY3RpZ29QdWJsaWNDb2RlU2lnbmluZ0NBUjM2LmNybDB5BggrBgEF
# BQcBAQRtMGswRAYIKwYBBQUHMAKGOGh0dHA6Ly9jcnQuc2VjdGlnby5jb20vU2Vj
# dGlnb1B1YmxpY0NvZGVTaWduaW5nQ0FSMzYuY3J0MCMGCCsGAQUFBzABhhdodHRw
# Oi8vb2NzcC5zZWN0aWdvLmNvbTANBgkqhkiG9w0BAQwFAAOCAYEABCLJuMZznf7W
# TFaysIt3aAF7wsDgP0WEJxSQ+0f20kEbt8FxCuKPUiHn8ntfAf6uH4QZITQCbhL0
# 0ABn6m26caMNNyeT6w06dVjwlm1yl/Ds/bxliRcicURn7ZHc2eeyRNNLMpxDEvFw
# sCzvT99jMkfWfVEa6Yizyfa0I3xzG9QVHb2jWsqJpu2liwJw/l+45uqPLDU+QJ9X
# MBAKG+6G1gzOrF/d8KYcCTQSQLLR/Ts7Oi8CEjl+rCkuwipvTdyqfITlLntGRwLW
# XRZeqObtdsMvs84nhhCOdHypze+xXzShTlipUujicJQK3GxXoAeSvPS3BOYjUpmj
# N1TAdgA1dRRHIxkh8OJU4NVsfljADHZf+5273xcSfbrubTYk+eAdLPpWTvx87cF2
# EFHM3bBaJ96Y7Da7JPWZWpQYuUh5CLvheoO7VohL967VQKZiUZy5FK9l6tmuJ27J
# VAreIyrOVF+FdZ0l/DjPvgF6MlRjvok4+8/qZelxPRsP03eliiirMIIGtDCCBJyg
# AwIBAgIQDcesVwX/IZkuQEMiDDpJhjANBgkqhkiG9w0BAQsFADBiMQswCQYDVQQG
# EwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNl
# cnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3QgRzQwHhcNMjUw
# NTA3MDAwMDAwWhcNMzgwMTE0MjM1OTU5WjBpMQswCQYDVQQGEwJVUzEXMBUGA1UE
# ChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQg
# VGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMIICIjANBgkqhkiG
# 9w0BAQEFAAOCAg8AMIICCgKCAgEAtHgx0wqYQXK+PEbAHKx126NGaHS0URedTa2N
# DZS1mZaDLFTtQ2oRjzUXMmxCqvkbsDpz4aH+qbxeLho8I6jY3xL1IusLopuW2qft
# JYJaDNs1+JH7Z+QdSKWM06qchUP+AbdJgMQB3h2DZ0Mal5kYp77jYMVQXSZH++0t
# rj6Ao+xh/AS7sQRuQL37QXbDhAktVJMQbzIBHYJBYgzWIjk8eDrYhXDEpKk7RdoX
# 0M980EpLtlrNyHw0Xm+nt5pnYJU3Gmq6bNMI1I7Gb5IBZK4ivbVCiZv7PNBYqHEp
# NVWC2ZQ8BbfnFRQVESYOszFI2Wv82wnJRfN20VRS3hpLgIR4hjzL0hpoYGk81coW
# J+KdPvMvaB0WkE/2qHxJ0ucS638ZxqU14lDnki7CcoKCz6eum5A19WZQHkqUJfdk
# DjHkccpL6uoG8pbF0LJAQQZxst7VvwDDjAmSFTUms+wV/FbWBqi7fTJnjq3hj0Xb
# Qcd8hjj/q8d6ylgxCZSKi17yVp2NL+cnT6Toy+rN+nM8M7LnLqCrO2JP3oW//1sf
# uZDKiDEb1AQ8es9Xr/u6bDTnYCTKIsDq1BtmXUqEG1NqzJKS4kOmxkYp2WyODi7v
# QTCBZtVFJfVZ3j7OgWmnhFr4yUozZtqgPrHRVHhGNKlYzyjlroPxul+bgIspzOwb
# tmsgY1MCAwEAAaOCAV0wggFZMBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYE
# FO9vU0rp5AZ8esrikFb2L9RJ7MtOMB8GA1UdIwQYMBaAFOzX44LScV1kTN8uZz/n
# upiuHA9PMA4GA1UdDwEB/wQEAwIBhjATBgNVHSUEDDAKBggrBgEFBQcDCDB3Bggr
# BgEFBQcBAQRrMGkwJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNv
# bTBBBggrBgEFBQcwAoY1aHR0cDovL2NhY2VydHMuZGlnaWNlcnQuY29tL0RpZ2lD
# ZXJ0VHJ1c3RlZFJvb3RHNC5jcnQwQwYDVR0fBDwwOjA4oDagNIYyaHR0cDovL2Ny
# bDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZFJvb3RHNC5jcmwwIAYDVR0g
# BBkwFzAIBgZngQwBBAIwCwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4ICAQAX
# zvsWgBz+Bz0RdnEwvb4LyLU0pn/N0IfFiBowf0/Dm1wGc/Do7oVMY2mhXZXjDNJQ
# a8j00DNqhCT3t+s8G0iP5kvN2n7Jd2E4/iEIUBO41P5F448rSYJ59Ib61eoalhnd
# 6ywFLerycvZTAz40y8S4F3/a+Z1jEMK/DMm/axFSgoR8n6c3nuZB9BfBwAQYK9FH
# aoq2e26MHvVY9gCDA/JYsq7pGdogP8HRtrYfctSLANEBfHU16r3J05qX3kId+ZOc
# zgj5kjatVB+NdADVZKON/gnZruMvNYY2o1f4MXRJDMdTSlOLh0HCn2cQLwQCqjFb
# qrXuvTPSegOOzr4EWj7PtspIHBldNE2K9i697cvaiIo2p61Ed2p8xMJb82Yosn0z
# 4y25xUbI7GIN/TpVfHIqQ6Ku/qjTY6hc3hsXMrS+U0yy+GWqAXam4ToWd2UQ1KYT
# 70kZjE4YtL8Pbzg0c1ugMZyZZd/BdHLiRu7hAWE6bTEm4XYRkA6Tl4KSFLFk43es
# aUeqGkH/wyW4N7OigizwJWeukcyIPbAvjSabnf7+Pu0VrFgoiovRDiyx3zEdmcif
# /sYQsfch28bZeUz2rtY/9TCA6TD8dC3JE3rYkrhLULy7Dc90G6e8BlqmyIjlgp2+
# VqsS9/wQD7yFylIz0scmbKvFoW2jNrbM1pD2T7m3XDCCBu0wggTVoAMCAQICEAhP
# 3DNPfkVO28MPj/mSGDUwDQYJKoZIhvcNAQELBQAwaTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMTAeFw0yNjA4
# MDUwMDAwMDBaFw0zNzExMDQyMzU5NTlaMGMxCzAJBgNVBAYTAlVTMRcwFQYDVQQK
# Ew5EaWdpQ2VydCwgSW5jLjE7MDkGA1UEAxMyRGlnaUNlcnQgU0hBMjU2IFJTQTQw
# OTYgVGltZXN0YW1wIFJlc3BvbmRlciAyMDI2IDEwggIiMA0GCSqGSIb3DQEBAQUA
# A4ICDwAwggIKAoICAQC2e6byyf7NSvjUm0xls/04xjD4fAkOkbnGQi7+Wpx81iYx
# fzViaxSIctuH3KSl5YEYpMuFgGsA31N2D9ATMbfZdw5uaAhuWevQKhDdZIB4Nnqc
# fpfpWQXJiQnDdAElETC+bhSEvNLGbA8DtwUpFMQ4yyYQSPqomT92osQAv6hBi47A
# TZS6JfVWe6XxhF4jJZ3iSAuf2Cros1czRSmWRHqMv9AfGZvp8ygYElhudpQjtcPp
# woOl6QrZJUyV3iINvN4cO05prGV0fkjG426xDr2d3z9lcSIHkdvGPdGUrXdxfVbg
# OUVcp2/8ISEzwKPW++Wa+E2ujI91EZtukGWDJ/xZ27k3oHKEXBRGfRTqjOU+jE3b
# a/5++JSE/7oNHnjs5mekExYN96LV/mxUbCKJb8pBNY4r3uD7hEmk/M81XhVgwDA7
# aMzYC3LZBg9WY5BMmbSay5ecmtJuXaB/0nKWmQmVZeqTVDgsmzHP5MQuhAJkiWNu
# C9MmCg9TZHXbJ2/yLVSov9p16UDTLtT0+aa1vN71fHeu1qMLlLNB3WOB/ADCxr3S
# /1hxI92Z6jKgEED/btwIvbfuXkNNhg8MtDg43c4tMZae9FvqMOt/9PvmAxF9TNIs
# IFB8G6yb36ZJZGUL8N/pL971DyLXcK6HM5PYnH5X+eVtczhCgHCVQCF6XDAlPQID
# AQABo4IBlTCCAZEwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUFMljijAu1Er7bpTz
# 5uNAfvXszeIwHwYDVR0jBBgwFoAU729TSunkBnx6yuKQVvYv1Ensy04wDgYDVR0P
# AQH/BAQDAgeAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMIMIGVBggrBgEFBQcBAQSB
# iDCBhTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMF0GCCsG
# AQUFBzAChlFodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVz
# dGVkRzRUaW1lU3RhbXBpbmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcnQwXwYDVR0f
# BFgwVjBUoFKgUIZOaHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1
# c3RlZEc0VGltZVN0YW1waW5nUlNBNDA5NlNIQTI1NjIwMjVDQTEuY3JsMCAGA1Ud
# IAQZMBcwCAYGZ4EMAQQCMAsGCWCGSAGG/WwHATANBgkqhkiG9w0BAQsFAAOCAgEA
# jcU6YR6dUgrfmawJgH59KECxa9Ji8sEi2g10CBDaMiqsaxWyW5cwlT/6ZF5sFzna
# zqVsoC85U9dqLOYqQwst+UQQoNlDHgKRLa3xoc+OReFreFhnTXSG0Vrd2E2CZqUf
# m+5a+He1MJ/h+tNLuA+0Zzhn/Fo+FDYAHWZHx4R79ZsfRFYe9UiXpXBDf6DkUo18
# 3Y38NYmR/XfDYf7YZ+oR9t3flbDwK+hgGMs0gNNp1w9Z2CyOyI5or/sSwomAuNQ0
# hWC9xoU4stD8aWsD7RkcmgVRs6vlIk3zPKQ+ylcheWkMlj+CoVRlFE55pv0ZWCaF
# t04lwP/rdGHE9qEVQZtyRE42ox7oNgC/r+Y4bSlZ3dw9K2x1xLtu6PkPKeLBFjzK
# igwfqm3Hm+k/+lnME8F5kPZTgiy2HLEHklpryqs6QHnPXrRNeIzkAMyylnRN8P0w
# mirS0WkU+ywpEWFZ4QNg+9xS43tTuW9x0eXh7NDc1P/sV+zWxHXKH8tFt1ncHdVz
# qrZaYPyYMLSn2TOXajveJW1L3joiQSPsWRGxkbDDW15jERFE4LvjnGu2O9zD1nLJ
# SMdlYZEikl4w2w+q4IN/R+TIe0H4ngCI1moJCTbevGH4punIxM1Uoi0nmX3ZK+Xb
# RT01uowE5ViXWHng0RgsmrX/EdYUo80r3TfMlkD0/YMxggYzMIIGLwIBATBoMFQx
# CzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxKzApBgNVBAMT
# IlNlY3RpZ28gUHVibGljIENvZGUgU2lnbmluZyBDQSBSMzYCEAec4OTRFH+FzTlz
# z3YtN+swCQYFKw4DAhoFAKB4MBgGCisGAQQBgjcCAQwxCjAIoAKAAKECgAAwGQYJ
# KoZIhvcNAQkDMQwGCisGAQQBgjcCAQQwHAYKKwYBBAGCNwIBCzEOMAwGCisGAQQB
# gjcCARUwIwYJKoZIhvcNAQkEMRYEFHweAiETQyo7hSafd9iRrBcmcjgWMA0GCSqG
# SIb3DQEBAQUABIICANkHk86HXlU1n1PeuK9JGmaGQ9LtjtaCLHJDHYY0obqWzCFq
# 1EVi91z8C3lJbmmg/+hG1WRXBXrBjeDwJtYtkG0B8xfZuf9SUVMQt4uboB+Ak3iA
# HdE0/GW3fIXBM8rT2sltY1HkKuzinm+dd13bkQ0FEBemj9owQ5AOF6GwnjQbP62o
# SULFX0ihnufF6n62dq7qL7iZQ30PdG4rf4BMRPhDg3Y3Ltg3LnpwUzMJCdl6kLre
# SiEE4H6fMbr4vUbOC5gadamc7Cy+WP1U2U2ucH85OOrs549JvyznYNsCIyWEZMCl
# 0gXPTXSiNoQNfoBz4JpfyPf8m8Oh542zAETTkG0VtSEPmYfpAlWEPKXdL6dXfHqM
# 98+5QpKEe9ElozoBCADS2DTG2IQizS67wDfDGkCOwUVmCu3Idqzf9VJce1qx0jW4
# NhEcu+3S13uyqSbA+1/NwaTr1NQkZE8UQOw98CJD7hu1pQb3YObq75tTMaqtZGwO
# qhMMxC8LdTdjy4vLqeGCBNg8qjKa0Y0LLDTGtKIQxvP29bdxjPZb0ZTmzajXqZ1q
# PP99CMvfYmhot01hHV0PAQ7OEdlj7h5tFQreaueMQYbbO9SgREa+V/1ug7yynt9W
# g9QAFL/H1aRdgQqSXKtKnFMdbFsTiaWt3jw9TpvXuQx1rl7EVAn57KpRH1DBoYID
# JjCCAyIGCSqGSIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+
# RU7bww+P+ZIYNTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG
# 9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTEyMzIxMzI0NlowLwYJKoZIhvcNAQkE
# MSIEIFNOYpBtJ11iMgSAVBWKtr+oIXSQI6IYX2wtXzrQ73sKMA0GCSqGSIb3DQEB
# AQUABIICAK9meoehBu/Q+LV5VmGi7NXgqmhh5yDKJjiFJs9gOQiZFo2kwDafys9i
# P+uj3EkSFWI9uGCx7mGXbm6l9y/4PMKsNvwVjLgMju7aVbhh8Jr9ZDJycxnGB+pQ
# fExYHhCEEIc0ijAdKLcvk3R3CWhyEEBoSgYhpZx5V5ihhWN3v7JuDJGCFxX6WhWm
# zCwXTV1cbIMlCij9UsMWqorm72vOI3W4F2rC0LLE+9qWUbooVGy9K7Fi0LX3KVav
# +rZgUl07snk2jmCfcWpBvvfVTV+9haBGH/LGTmuV5B4lem/ci3w7pn3VeMR89B4v
# O79ckcTB5OqXSPhlfFYxLSjAWeiQvQL8NRGbkENABEUY9IbnlopaEWgpl4pNglEG
# XmZGNQlXgm/B49mMDt/tGSTCDmKUs2dbhb4fazvQTuLTxyBhJIdK3L+paXfW9jIb
# mby6r+YAOG4128i+D+i+2h+BYjox5oOcZB1jasCUzAfxvXcY6zKkxP3wNWFE/jOc
# fAgWJPEgighYz5cJlz0L8sIUSZ9pGZ32SI6hFWBnz2AnsDoCNvqZwKgm5kIX1vYS
# p9y4A7pW5cOdnBaaCEizDd4j82Xk+kHhzDkDoXlxSshtErNqtjGY3JbhpNE8YNvw
# tCSJB15wz182pXHijy2DNAamE/SBucGEegVW5Vlv2LgSCj1rL/HT
# SIG # End signature block
