# =============================================================================
# OCI (Oracle Cloud Infrastructure) Helpers for WhatsUpGoldPS
# Requires the OCI PowerShell modules. Install them:
#   Install-Module -Name OCI.PSModules -Scope CurrentUser -Force
# Or install individual modules:
#   Install-Module -Name OCI.PSModules.Identity, OCI.PSModules.Compute,
#       OCI.PSModules.Core, OCI.PSModules.Database,
#       OCI.PSModules.Loadbalancer -Scope CurrentUser -Force
# For monitoring metrics, install the OCI CLI:
#   https://docs.oracle.com/en-us/iaas/Content/API/SDKDocs/cliinstall.htm
# Configure authentication (API key config file):
#   https://docs.oracle.com/en-us/iaas/Content/API/Concepts/sdkconfig.htm
# =============================================================================

function Connect-OCIProfile {
    <#
    .SYNOPSIS
        Validates OCI configuration and tests connectivity.
    .DESCRIPTION
        Checks that the OCI config file exists and validates connectivity
        by listing available OCI regions. Authentication is handled by the
        config file - this function only verifies it works.
    .PARAMETER ConfigFile
        Path to the OCI config file. Defaults to ~/.oci/config.
    .PARAMETER Profile
        The profile name in the config file. Defaults to DEFAULT.
    .EXAMPLE
        Connect-OCIProfile
        Validates the default OCI config file (~/.oci/config) with the DEFAULT profile.
    .EXAMPLE
        Connect-OCIProfile -ConfigFile "C:\oci\config" -Profile "production"
        Validates connectivity using a custom config file and the "production" profile.
    #>
    param(
        [string]$ConfigFile,
        [string]$Profile
    )

    if (-not $ConfigFile) {
        $ConfigFile = Join-Path $env:USERPROFILE ".oci\config"
    }

    if (-not (Test-Path $ConfigFile)) {
        throw "OCI config file not found: $ConfigFile. See: https://docs.oracle.com/en-us/iaas/Content/API/Concepts/sdkconfig.htm"
    }

    $splat = @{ ErrorAction = "Stop"; FullResponse = $true }
    if ($ConfigFile) { $splat["ConfigFile"] = $ConfigFile }
    if ($Profile) { $splat["Profile"] = $Profile }

    try {
        $regions = Get-OCIIdentityRegionsList @splat
        $regionNames = ($regions.Items | ForEach-Object { $_.Name }) -join ", "
        Write-Verbose "Connected to OCI. Available regions: $regionNames"
    }
    catch {
        throw "Failed to connect to OCI: $($_.Exception.Message)"
    }
}

function Get-OCISubscribedRegions {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$TenancyId,
        [string]$ConfigFile,
        [string]$Profile
    )

    $splat = @{ TenancyId = $TenancyId; FullResponse = $true; ErrorAction = 'Stop' }
    if ($ConfigFile) { $splat.ConfigFile = $ConfigFile }
    if ($Profile) { $splat.Profile = $Profile }
    $response = Get-OCIIdentityRegionSubscriptionsList @splat
    if (-not $response -or -not $response.PSObject.Properties['Items'] -or $null -eq $response.Items) {
        throw 'OCI returned an invalid region subscription response.'
    }
    $regions = [System.Collections.Generic.List[string]]::new()
    $seen = @{}
    foreach ($subscription in $response.Items) {
        $name = [string]$subscription.RegionName
        if ($name -cnotmatch '^[a-z0-9]+(?:-[a-z0-9]+)+$' -or
            [string]$subscription.Status -ne 'READY' -or $seen.ContainsKey($name)) {
            throw 'OCI returned an invalid, duplicate, or non-ready region subscription.'
        }
        $seen[$name] = $true
        $regions.Add($name)
    }
    if (-not $regions.Count) { throw 'OCI returned no ready region subscriptions.' }
    return $regions.ToArray()
}

function Get-OCICompartments {
    <#
    .SYNOPSIS
        Returns all active compartments in a tenancy.
    .DESCRIPTION
        Lists active compartments throughout the tenancy hierarchy.
        Handles pagination automatically. Results depend on OCI permissions.
    .PARAMETER TenancyId
        The OCID of the tenancy (root compartment).
    .PARAMETER ConfigFile
        Path to the OCI config file.
    .PARAMETER Profile
        The profile name in the config file.
    .PARAMETER Region
        Override the OCI region used for the identity request.
    .EXAMPLE
        Get-OCICompartments -TenancyId "ocid1.tenancy.oc1..aaaaaaaexample"
        Returns all active compartments in the tenancy using default config.
    .EXAMPLE
        Get-OCICompartments -TenancyId $tenancyId -ConfigFile "C:\oci\config" -Profile "dev"
        Returns compartments using a custom config file and profile.
    #>
    param(
        [Parameter(Mandatory)][string]$TenancyId,
        [string]$ConfigFile,
        [string]$Profile,
        [string]$Region
    )

    $splat = @{ CompartmentId = $TenancyId; CompartmentIdInSubtree = $true; AccessLevel = 'ANY'; ErrorAction = "Stop"; FullResponse = $true }
    if ($ConfigFile) { $splat["ConfigFile"] = $ConfigFile }
    if ($Profile) { $splat["Profile"] = $Profile }
    if ($Region) { $splat["Region"] = $Region }

    $allItems = @(Get-OCIListPages -CommandName 'Get-OCIIdentityCompartmentsList' -Parameters $splat)

    foreach ($c in $allItems) {
        if ("$($c.LifecycleState)" -ne "ACTIVE") { continue }
        [PSCustomObject]@{
            CompartmentId  = "$($c.Id)"
            Name           = "$($c.Name)"
            Description    = if ($c.Description) { "$($c.Description)" } else { "" }
            LifecycleState = "$($c.LifecycleState)"
            TimeCreated    = if ($c.TimeCreated) { "$($c.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))" } else { "N/A" }
        }
    }
}

function Get-OCIListPages {
    param([string]$CommandName, [hashtable]$Parameters)

    $items = [System.Collections.Generic.List[object]]::new()
    $seenPages = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    do {
        $response = & $CommandName @Parameters
        if (-not $response -or -not $response.PSObject.Properties['Items'] -or $null -eq $response.Items) {
            throw "OCI returned an invalid page from $CommandName."
        }
        foreach ($item in $response.Items) {
            if ($null -eq $item) { throw "OCI returned a null item from $CommandName." }
            $items.Add($item)
        }
        $nextPage = [string]$response.OpcNextPage
        if ($nextPage) {
            if (-not $seenPages.Add($nextPage)) { throw "OCI pagination repeated a page token from $CommandName." }
            $Parameters['Page'] = $nextPage
        }
    } while ($nextPage)
    return $items.ToArray()
}

function Get-OCIComputeInstances {
    <#
    .SYNOPSIS
        Returns all compute instances in a compartment with IP addresses.
    .DESCRIPTION
        Lists compute instances and resolves their primary VNIC IP addresses
        via the VNIC attachment and VNIC detail APIs.
    .PARAMETER CompartmentId
        The OCID of the compartment.
    .PARAMETER Region
        Override the OCI region.
    .PARAMETER ConfigFile
        Path to the OCI config file.
    .PARAMETER Profile
        The profile name in the config file.
    .PARAMETER RequireCompleteInventory
        Reject failed or incomplete VNIC resolution rather than returning unknown addresses.
    .EXAMPLE
        Get-OCIComputeInstances -CompartmentId "ocid1.compartment.oc1..aaaaaaaexample"
        Returns all compute instances in the specified compartment.
    .EXAMPLE
        Get-OCIComputeInstances -CompartmentId $compartmentId -Region "us-ashburn-1"
        Returns compute instances in a specific region.
    .EXAMPLE
        Get-OCIComputeInstances -CompartmentId $compartmentId | Where-Object { $_.LifecycleState -eq "RUNNING" }
        Returns only running compute instances.
    #>
    param(
        [Parameter(Mandatory)][string]$CompartmentId,
        [string]$Region,
        [string]$ConfigFile,
        [string]$Profile,
        [switch]$RequireCompleteInventory
    )

    $splat = @{ CompartmentId = $CompartmentId; ErrorAction = "Stop"; FullResponse = $true }
    if ($Region) { $splat["Region"] = $Region }
    if ($ConfigFile) { $splat["ConfigFile"] = $ConfigFile }
    if ($Profile) { $splat["Profile"] = $Profile }

    $allItems = @(Get-OCIListPages -CommandName 'Get-OCIComputeInstancesList' -Parameters $splat)

    $results = [System.Collections.Generic.List[object]]::new()
    foreach ($inst in $allItems) {
        $publicIP  = "N/A"
        $privateIP = "N/A"
        $vnicName  = "N/A"

        # Resolve IPs via VNIC attachments
        try {
            $vnicSplat = @{
                CompartmentId = $CompartmentId
                InstanceId    = $inst.Id
                ErrorAction   = "Stop"
            }
            if ($Region) { $vnicSplat["Region"] = $Region }
            if ($ConfigFile) { $vnicSplat["ConfigFile"] = $ConfigFile }
            if ($Profile) { $vnicSplat["Profile"] = $Profile }

            $vnicSplat['FullResponse'] = $true
            $seenPages = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
            $foundPrimary = $false
            $hasAttachedVnic = $false
            do {
                $vnicAttachments = Get-OCIComputeVnicAttachmentsList @vnicSplat
                if (-not $vnicAttachments -or -not $vnicAttachments.PSObject.Properties['Items'] -or $null -eq $vnicAttachments.Items) {
                    throw 'OCI returned an invalid VNIC attachment page.'
                }
                foreach ($att in $vnicAttachments.Items) {
                    if ($null -eq $att -or -not $att.PSObject.Properties['LifecycleState'] -or -not $att.LifecycleState) {
                        throw 'OCI returned an invalid VNIC attachment.'
                    }
                    if ("$($att.LifecycleState)" -ne "ATTACHED") { continue }
                    $hasAttachedVnic = $true
                    if (-not $att.VnicId) { throw 'OCI returned an attached VNIC without an ID.' }

                    $vnicGetSplat = @{ VnicId = $att.VnicId; ErrorAction = "Stop" }
                    if ($Region) { $vnicGetSplat["Region"] = $Region }
                    if ($ConfigFile) { $vnicGetSplat["ConfigFile"] = $ConfigFile }
                    if ($Profile) { $vnicGetSplat["Profile"] = $Profile }

                    $vnic = Get-OCIVirtualNetworkVnic @vnicGetSplat
                    if (-not $vnic -or -not $vnic.PSObject.Properties['IsPrimary'] -or $vnic.IsPrimary -isnot [bool]) {
                        throw 'OCI returned an invalid VNIC.'
                    }
                    if ($vnic.IsPrimary) {
                        $publicIP  = if ($vnic.PublicIp) { "$($vnic.PublicIp)" } else { "N/A" }
                        $privateIP = if ($vnic.PrivateIp) { "$($vnic.PrivateIp)" } else { "N/A" }
                        $vnicName = if ($vnic.DisplayName) { "$($vnic.DisplayName)" } else { "N/A" }
                        $foundPrimary = $true
                        break
                    }
                }
                $nextPage = [string]$vnicAttachments.OpcNextPage
                if (-not $foundPrimary -and $nextPage) {
                    if (-not $seenPages.Add($nextPage)) { throw 'OCI VNIC attachment pagination repeated a page token.' }
                    $vnicSplat['Page'] = $nextPage
                }
            } while (-not $foundPrimary -and $nextPage)
            if ($hasAttachedVnic -and -not $foundPrimary) { throw 'OCI returned attached VNICs without a primary VNIC.' }
        }
        catch {
            $publicIP = "N/A"; $privateIP = "N/A"; $vnicName = "N/A"
            if ($RequireCompleteInventory) { throw "Could not resolve VNIC for $($inst.DisplayName): $($_.Exception.Message)" }
            Write-Warning "Could not resolve VNIC for $($inst.DisplayName): $($_.Exception.Message)"
        }

        # Freeform tags
        $tags = if ($inst.FreeformTags -and $inst.FreeformTags.Count -gt 0) {
            ($inst.FreeformTags.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "; "
        } else { "" }

        $results.Add([PSCustomObject]@{
            Name               = if ($inst.DisplayName) { "$($inst.DisplayName)" } else { "$($inst.Id)" }
            InstanceId         = "$($inst.Id)"
            Shape              = "$($inst.Shape)"
            LifecycleState     = "$($inst.LifecycleState)"
            AvailabilityDomain = if ($inst.AvailabilityDomain) { "$($inst.AvailabilityDomain)" } else { "N/A" }
            FaultDomain        = if ($inst.FaultDomain) { "$($inst.FaultDomain)" } else { "N/A" }
            Region             = if ($Region) { $Region } else { "default" }
            CompartmentId      = "$($inst.CompartmentId)"
            PublicIP           = $publicIP
            PrivateIP          = $privateIP
            VnicName           = $vnicName
            ImageId            = if ($inst.ImageId) { "$($inst.ImageId)" } else { "N/A" }
            TimeCreated        = if ($inst.TimeCreated) { "$($inst.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))" } else { "N/A" }
            Tags               = $tags
        })
    }
    return $results.ToArray()
}

function Get-OCIDBSystems {
    <#
    .SYNOPSIS
        Returns all Oracle DB System instances in a compartment.
    .DESCRIPTION
        Lists DB Systems and attempts DNS resolution for node IP addresses.
    .PARAMETER CompartmentId
        The OCID of the compartment.
    .PARAMETER Region
        Override the OCI region.
    .PARAMETER ConfigFile
        Path to the OCI config file.
    .PARAMETER Profile
        The profile name in the config file.
    .EXAMPLE
        Get-OCIDBSystems -CompartmentId "ocid1.compartment.oc1..aaaaaaaexample"
        Returns all Oracle DB System instances in the compartment.
    .EXAMPLE
        Get-OCIDBSystems -CompartmentId $compartmentId -Region "us-phoenix-1"
        Returns DB Systems in a specific region.
    #>
    param(
        [Parameter(Mandatory)][string]$CompartmentId,
        [string]$Region,
        [string]$ConfigFile,
        [string]$Profile
    )

    $splat = @{ CompartmentId = $CompartmentId; ErrorAction = "Stop"; FullResponse = $true }
    if ($Region) { $splat["Region"] = $Region }
    if ($ConfigFile) { $splat["ConfigFile"] = $ConfigFile }
    if ($Profile) { $splat["Profile"] = $Profile }

    $allItems = @(Get-OCIListPages -CommandName 'Get-OCIDatabaseDbSystemsList' -Parameters $splat)

    foreach ($db in $allItems) {
        # Attempt DNS resolution for node IP
        $nodeIPs = "N/A"
        if ($db.Hostname -and $db.Domain) {
            $fqdn = "$($db.Hostname).$($db.Domain)"
            try {
                $resolved = [System.Net.Dns]::GetHostAddresses($fqdn)
                if ($resolved) { $nodeIPs = ($resolved | ForEach-Object { $_.IPAddressToString }) -join ", " }
            }
            catch { }
        }

        # Scan IPs
        $scanIPs = if ($db.ScanIpIds -and $db.ScanIpIds.Count -gt 0) {
            ($db.ScanIpIds) -join ", "
        } else { "N/A" }

        [PSCustomObject]@{
            Name                 = if ($db.DisplayName) { "$($db.DisplayName)" } else { "$($db.Id)" }
            DBSystemId           = "$($db.Id)"
            Shape                = if ($db.Shape) { "$($db.Shape)" } else { "N/A" }
            LifecycleState       = "$($db.LifecycleState)"
            AvailabilityDomain   = if ($db.AvailabilityDomain) { "$($db.AvailabilityDomain)" } else { "N/A" }
            Region               = if ($Region) { $Region } else { "default" }
            CompartmentId        = "$($db.CompartmentId)"
            Hostname             = if ($db.Hostname) { "$($db.Hostname)" } else { "N/A" }
            Domain               = if ($db.Domain) { "$($db.Domain)" } else { "N/A" }
            NodeIPs              = $nodeIPs
            ScanIPs              = $scanIPs
            CpuCoreCount         = if ($db.CpuCoreCount) { "$($db.CpuCoreCount)" } else { "N/A" }
            DataStorageSizeInGBs = if ($db.DataStorageSizeInGBs) { "$($db.DataStorageSizeInGBs)" } else { "N/A" }
            NodeCount            = if ($db.NodeCount) { "$($db.NodeCount)" } else { "N/A" }
            DatabaseEdition      = if ($db.DatabaseEdition) { "$($db.DatabaseEdition)" } else { "N/A" }
            DiskRedundancy       = if ($db.DiskRedundancy) { "$($db.DiskRedundancy)" } else { "N/A" }
            LicenseModel         = if ($db.LicenseModel) { "$($db.LicenseModel)" } else { "N/A" }
            Version              = if ($db.Version) { "$($db.Version)" } else { "N/A" }
            TimeCreated          = if ($db.TimeCreated) { "$($db.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))" } else { "N/A" }
        }
    }
}

function Get-OCIAutonomousDatabases {
    <#
    .SYNOPSIS
        Returns all Autonomous Database instances in a compartment.
    .PARAMETER CompartmentId
        The OCID of the compartment.
    .PARAMETER Region
        Override the OCI region.
    .PARAMETER ConfigFile
        Path to the OCI config file.
    .PARAMETER Profile
        The profile name in the config file.
    .EXAMPLE
        Get-OCIAutonomousDatabases -CompartmentId "ocid1.compartment.oc1..aaaaaaaexample"
        Returns all Autonomous Database instances in the compartment.
    .EXAMPLE
        Get-OCIAutonomousDatabases -CompartmentId $compartmentId | Where-Object { $_.DbWorkload -eq "OLTP" }
        Returns only OLTP Autonomous Database instances.
    #>
    param(
        [Parameter(Mandatory)][string]$CompartmentId,
        [string]$Region,
        [string]$ConfigFile,
        [string]$Profile
    )

    $splat = @{ CompartmentId = $CompartmentId; ErrorAction = "Stop"; FullResponse = $true }
    if ($Region) { $splat["Region"] = $Region }
    if ($ConfigFile) { $splat["ConfigFile"] = $ConfigFile }
    if ($Profile) { $splat["Profile"] = $Profile }

    $allItems = @(Get-OCIListPages -CommandName 'Get-OCIDatabaseAutonomousDatabasesList' -Parameters $splat)

    foreach ($adb in $allItems) {
        $privateEndpointIp = if ($adb.PrivateEndpointIp) { "$($adb.PrivateEndpointIp)" } else { "N/A" }

        [PSCustomObject]@{
            Name                 = if ($adb.DisplayName) { "$($adb.DisplayName)" } else { "$($adb.Id)" }
            AutonomousDbId       = "$($adb.Id)"
            DbWorkload           = if ($adb.DbWorkload) { "$($adb.DbWorkload)" } else { "N/A" }
            LifecycleState       = "$($adb.LifecycleState)"
            Region               = if ($Region) { $Region } else { "default" }
            CompartmentId        = "$($adb.CompartmentId)"
            CpuCoreCount         = if ($adb.CpuCoreCount) { "$($adb.CpuCoreCount)" } else { "N/A" }
            DataStorageSizeInTBs = if ($adb.DataStorageSizeInTBs) { "$($adb.DataStorageSizeInTBs)" } else { "N/A" }
            PrivateEndpointIp    = $privateEndpointIp
            IsFreeTier           = if ($null -ne $adb.IsFreeTier) { "$($adb.IsFreeTier)" } else { "N/A" }
            LicenseModel         = if ($adb.LicenseModel) { "$($adb.LicenseModel)" } else { "N/A" }
            DbVersion            = if ($adb.DbVersion) { "$($adb.DbVersion)" } else { "N/A" }
            IsAutoScalingEnabled = if ($null -ne $adb.IsAutoScalingEnabled) { "$($adb.IsAutoScalingEnabled)" } else { "N/A" }
            IsDedicated          = if ($null -ne $adb.IsDedicated) { "$($adb.IsDedicated)" } else { "N/A" }
            TimeCreated          = if ($adb.TimeCreated) { "$($adb.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))" } else { "N/A" }
        }
    }
}

function Get-OCILoadBalancers {
    <#
    .SYNOPSIS
        Returns all load balancers in a compartment.
    .PARAMETER CompartmentId
        The OCID of the compartment.
    .PARAMETER Region
        Override the OCI region.
    .PARAMETER ConfigFile
        Path to the OCI config file.
    .PARAMETER Profile
        The profile name in the config file.
    .EXAMPLE
        Get-OCILoadBalancers -CompartmentId "ocid1.compartment.oc1..aaaaaaaexample"
        Returns all load balancers in the compartment.
    .EXAMPLE
        Get-OCILoadBalancers -CompartmentId $compartmentId -Region "us-ashburn-1" | Where-Object { $_.LifecycleState -eq "ACTIVE" }
        Returns only active load balancers in us-ashburn-1.
    #>
    param(
        [Parameter(Mandatory)][string]$CompartmentId,
        [string]$Region,
        [string]$ConfigFile,
        [string]$Profile
    )

    $splat = @{ CompartmentId = $CompartmentId; ErrorAction = "Stop"; FullResponse = $true }
    if ($Region) { $splat["Region"] = $Region }
    if ($ConfigFile) { $splat["ConfigFile"] = $ConfigFile }
    if ($Profile) { $splat["Profile"] = $Profile }

    $allItems = @(Get-OCIListPages -CommandName 'Get-OCILoadbalancerLoadBalancersList' -Parameters $splat)

    foreach ($lb in $allItems) {
        # IP addresses
        $ipAddresses = "N/A"
        $primaryIP   = "N/A"
        if ($lb.IpAddresses -and $lb.IpAddresses.Count -gt 0) {
            $ipAddresses = ($lb.IpAddresses | ForEach-Object { "$($_.IpAddress)" }) -join ", "
            $primaryIP = "$($lb.IpAddresses[0].IpAddress)"
        }

        [PSCustomObject]@{
            Name            = if ($lb.DisplayName) { "$($lb.DisplayName)" } else { "$($lb.Id)" }
            LoadBalancerId  = "$($lb.Id)"
            ShapeName       = if ($lb.ShapeName) { "$($lb.ShapeName)" } else { "N/A" }
            LifecycleState  = "$($lb.LifecycleState)"
            Region          = if ($Region) { $Region } else { "default" }
            CompartmentId   = "$($lb.CompartmentId)"
            PrimaryIP       = $primaryIP
            AllIPs          = $ipAddresses
            IsPrivate       = if ($null -ne $lb.IsPrivate) { "$($lb.IsPrivate)" } else { "N/A" }
            SubnetIds       = if ($lb.SubnetIds) { ($lb.SubnetIds) -join ", " } else { "N/A" }
            BackendSetCount = if ($lb.BackendSets) { "$($lb.BackendSets.Count)" } else { "0" }
            ListenerCount   = if ($lb.Listeners) { "$($lb.Listeners.Count)" } else { "0" }
            TimeCreated     = if ($lb.TimeCreated) { "$($lb.TimeCreated.ToString('yyyy-MM-dd HH:mm:ss'))" } else { "N/A" }
        }
    }
}

function Get-OCIMonitoringMetrics {
    <#
    .SYNOPSIS
        Returns recent OCI Monitoring metric data for a resource.
    .DESCRIPTION
        Uses the OCI CLI to query the Monitoring service for metric data.
        Requires the OCI CLI to be installed and configured.
    .PARAMETER CompartmentId
        The OCID of the compartment.
    .PARAMETER Namespace
        The metric namespace (e.g. oci_computeagent, oci_database, oci_lbaas).
    .PARAMETER ResourceId
        The OCID of the resource.
    .PARAMETER MetricNames
        Array of metric names to query. If omitted, uses defaults per namespace.
    .PARAMETER Region
        Override the OCI region.
    .EXAMPLE
        Get-OCIMonitoringMetrics -CompartmentId $compartmentId -Namespace "oci_computeagent" -ResourceId "ocid1.instance.oc1..aaaaaaaexample"
        Returns default compute metrics (CPU, memory, disk, network) for the specified instance.
    .EXAMPLE
        Get-OCIMonitoringMetrics -CompartmentId $compartmentId -Namespace "oci_lbaas" -ResourceId $lbId -MetricNames @("ActiveConnections")
        Returns only the ActiveConnections metric for a load balancer.
    #>
    param(
        [Parameter(Mandatory)][string]$CompartmentId,
        [Parameter(Mandatory)][string]$Namespace,
        [Parameter(Mandatory)][string]$ResourceId,
        [string[]]$MetricNames,
        [string]$Region
    )

    if (-not (Get-Command oci -ErrorAction SilentlyContinue)) {
        Write-Verbose "OCI CLI not available - skipping metrics collection"
        return @()
    }

    # Default metrics per namespace
    if (-not $MetricNames) {
        $MetricNames = switch ($Namespace) {
            "oci_computeagent" {
                @("CpuUtilization", "MemoryUtilization", "DiskBytesRead",
                  "DiskBytesWritten", "NetworksBytesIn", "NetworksBytesOut")
            }
            "oci_database" {
                @("CpuUtilization", "StorageUtilization")
            }
            "oci_autonomous_database" {
                @("CpuUtilization", "StorageUtilized", "CurrentLogons")
            }
            "oci_lbaas" {
                @("ActiveConnections", "BytesReceived", "BytesSent",
                  "HttpRequests", "ResponseTimeFirstByte")
            }
            default { @() }
        }
    }

    $startTime = (Get-Date).AddHours(-1).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z")
    $endTime   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.000Z")

    $results = @()
    foreach ($metricName in $MetricNames) {
        try {
            $queryText = "${metricName}[1h]{resourceId = `"${ResourceId}`"}.mean()"

            $cliArgs = @(
                "monitoring", "metric-data", "summarize-metrics-data",
                "--compartment-id", $CompartmentId,
                "--namespace", $Namespace,
                "--query-text", $queryText,
                "--start-time", $startTime,
                "--end-time", $endTime,
                "--output", "json"
            )
            if ($Region) { $cliArgs += @("--region", $Region) }

            $json = & oci @cliArgs 2>&1
            if ($LASTEXITCODE -ne 0) {
                Write-Verbose "OCI CLI error for $metricName : $json"
                continue
            }

            $data = $json | ConvertFrom-Json
            $lastValue = "N/A"
            $unit = "N/A"

            if ($data.data -and $data.data.Count -gt 0) {
                $series = $data.data[0]
                $unit = if ($series.unit) { "$($series.unit)" } else { "N/A" }
                if ($series.'aggregated-datapoints' -and $series.'aggregated-datapoints'.Count -gt 0) {
                    $latest = $series.'aggregated-datapoints' | Select-Object -Last 1
                    if ($null -ne $latest.value) {
                        $lastValue = "$([math]::Round($latest.value, 4))"
                    }
                }
            }

            $results += [PSCustomObject]@{
                MetricName = $metricName
                Namespace  = $Namespace
                LastValue  = $lastValue
                Unit       = $unit
            }
        }
        catch {
            Write-Verbose "Could not retrieve metric $metricName : $($_.Exception.Message)"
        }
    }

    return $results
}

function Resolve-OCIResourceIP {
    <#
    .SYNOPSIS
        Resolves an IP address for an OCI resource.
    .DESCRIPTION
        For Compute returns public IP (preferred) or private IP.
        For DB Systems returns the first resolved node IP.
        For Autonomous Databases returns the private endpoint IP.
        For Load Balancers returns the primary IP.
    .PARAMETER ResourceType
        The type of resource: Compute, DBSystem, AutonomousDB, or LoadBalancer.
    .PARAMETER Resource
        The resource object from the corresponding Get-OCI* function.
    .EXAMPLE
        $instances = Get-OCIComputeInstances -CompartmentId $compartmentId
        $ip = Resolve-OCIResourceIP -ResourceType "Compute" -Resource $instances[0]
        Resolves the IP for the first compute instance (prefers public IP).
    .EXAMPLE
        $lbs = Get-OCILoadBalancers -CompartmentId $compartmentId
        Resolve-OCIResourceIP -ResourceType "LoadBalancer" -Resource $lbs[0]
        Returns the primary IP of the first load balancer.
    .EXAMPLE
        $dbs = Get-OCIAutonomousDatabases -CompartmentId $compartmentId
        Resolve-OCIResourceIP -ResourceType "AutonomousDB" -Resource $dbs[0]
        Returns the private endpoint IP of the first Autonomous Database.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet("Compute", "DBSystem", "AutonomousDB", "LoadBalancer")][string]$ResourceType,
        [Parameter(Mandatory)]$Resource
    )

    $ip = $null

    switch ($ResourceType) {
        "Compute" {
            if ($Resource.PublicIP -and $Resource.PublicIP -ne "N/A") {
                $ip = $Resource.PublicIP
            }
            elseif ($Resource.PrivateIP -and $Resource.PrivateIP -ne "N/A") {
                $ip = $Resource.PrivateIP
            }
        }
        "DBSystem" {
            if ($Resource.NodeIPs -and $Resource.NodeIPs -ne "N/A") {
                $ip = ($Resource.NodeIPs -split ",")[0].Trim()
            }
            elseif ($Resource.Hostname -and $Resource.Hostname -ne "N/A" -and
                    $Resource.Domain -and $Resource.Domain -ne "N/A") {
                $fqdn = "$($Resource.Hostname).$($Resource.Domain)"
                try {
                    $resolved = [System.Net.Dns]::GetHostAddresses($fqdn)
                    if ($resolved) { $ip = $resolved[0].IPAddressToString }
                }
                catch { }
            }
        }
        "AutonomousDB" {
            if ($Resource.PrivateEndpointIp -and $Resource.PrivateEndpointIp -ne "N/A") {
                $ip = $Resource.PrivateEndpointIp
            }
        }
        "LoadBalancer" {
            if ($Resource.PrimaryIP -and $Resource.PrimaryIP -ne "N/A") {
                $ip = $Resource.PrimaryIP
            }
        }
    }

    return $ip
}

function Get-OCIDashboard {
    <#
    .SYNOPSIS
        Builds a unified dashboard view of OCI Compute, DB Systems, Autonomous DBs, and Load Balancers.
    .DESCRIPTION
        Iterates compartments and collects compute instances, DB systems, autonomous
        databases, and load balancers into a flat collection suitable for Bootstrap
        Table display. Each row contains resource type, name, lifecycle state,
        resolved IP, region, availability domain, shape, creation time, and tags.
    .PARAMETER TenancyId
        The OCID of the tenancy (root compartment).
    .PARAMETER CompartmentIds
        Optional array of compartment OCIDs to limit scope. If omitted, discovers
        and scans all active compartments under the tenancy.
    .PARAMETER Region
        OCI region override (e.g. us-ashburn-1). Uses the configured default if omitted.
    .PARAMETER ConfigFile
        Path to the OCI config file. Defaults to ~/.oci/config.
    .PARAMETER Profile
        The OCI config profile name to use. Defaults to DEFAULT.
    .PARAMETER IncludeDBSystems
        Include Oracle DB Systems in the results. Defaults to $true.
    .PARAMETER IncludeAutonomousDBs
        Include Autonomous Databases in the results. Defaults to $true.
    .PARAMETER IncludeLoadBalancers
        Include Load Balancers in the results. Defaults to $true.
    .EXAMPLE
        Get-OCIDashboard -TenancyId "ocid1.tenancy.oc1..aaaaaaaexample"

        Returns all resources across all active compartments.
    .EXAMPLE
        Get-OCIDashboard -TenancyId $tenancyId -CompartmentIds $compId -IncludeDBSystems $false

        Returns compute, autonomous DBs, and load balancers from a single compartment.
    .EXAMPLE
        Connect-OCIProfile -ConfigFile "~/.oci/config" -Profile "PROD"
        $data = Get-OCIDashboard -TenancyId $tenancyId -Region "us-ashburn-1"
        Export-OCIDashboardHtml -DashboardData $data -OutputPath "C:\Reports\oci.html"
        Start-Process "C:\Reports\oci.html"

        End-to-end: configure profile, gather data, export HTML, and open in browser.
    .OUTPUTS
        PSCustomObject[]
        Each object contains: ResourceType, Name, LifecycleState, IPAddress, PrivateIP,
        Region, AvailabilityDomain, Shape, TimeCreated, Tags.
    .NOTES
        Author  : jason@wug.ninja
        Version : 1.0.0
        Date    : 2025-07-15
        Requires: PowerShell 5.1+, OCI.PSModules, OCI config file (~/.oci/config).
    .LINK
        https://github.com/jayyx2/WhatsUpGoldPS
    #>
    param(
        [Parameter(Mandatory)][string]$TenancyId,
        [string[]]$CompartmentIds,
        [string]$Region,
        [string]$ConfigFile,
        [string]$Profile,
        [bool]$IncludeDBSystems = $true,
        [bool]$IncludeAutonomousDBs = $true,
        [bool]$IncludeLoadBalancers = $true
    )

    $commonSplat = @{}
    if ($Region)     { $commonSplat["Region"] = $Region }
    if ($ConfigFile) { $commonSplat["ConfigFile"] = $ConfigFile }
    if ($Profile)    { $commonSplat["Profile"] = $Profile }

    if (-not $CompartmentIds) {
        try {
            $compartments = Get-OCICompartments -TenancyId $TenancyId @commonSplat
            $CompartmentIds = @($TenancyId) + @($compartments | Select-Object -ExpandProperty CompartmentId)
        }
        catch {
            Write-Warning "Failed to list compartments: $($_.Exception.Message)"
            $CompartmentIds = @($TenancyId)
        }
    }

    $results = @()
    foreach ($compId in $CompartmentIds) {
        # Compute
        try {
            $instances = Get-OCIComputeInstances -CompartmentId $compId @commonSplat
            foreach ($inst in $instances) {
                $ip = Resolve-OCIResourceIP -ResourceType "Compute" -Resource $inst
                $results += [PSCustomObject]@{
                    ResourceType       = "Compute"
                    Name               = $inst.Name
                    LifecycleState     = $inst.LifecycleState
                    IPAddress          = if ($ip) { $ip } else { "N/A" }
                    PrivateIP          = $inst.PrivateIP
                    Region             = $inst.Region
                    AvailabilityDomain = $inst.AvailabilityDomain
                    Shape              = $inst.Shape
                    TimeCreated        = $inst.TimeCreated
                    Tags               = $inst.Tags
                }
            }
        }
        catch { Write-Warning "Compute query failed for compartment ${compId}: $($_.Exception.Message)" }

        # DB Systems
        if ($IncludeDBSystems) {
            try {
                $dbs = Get-OCIDBSystems -CompartmentId $compId @commonSplat
                foreach ($db in $dbs) {
                    $ip = Resolve-OCIResourceIP -ResourceType "DBSystem" -Resource $db
                    $results += [PSCustomObject]@{
                        ResourceType       = "DBSystem"
                        Name               = $db.Name
                        LifecycleState     = $db.LifecycleState
                        IPAddress          = if ($ip) { $ip } else { "N/A" }
                        PrivateIP          = "N/A"
                        Region             = $db.Region
                        AvailabilityDomain = $db.AvailabilityDomain
                        Shape              = $db.Shape
                        TimeCreated        = $db.TimeCreated
                        Tags               = ""
                    }
                }
            }
            catch { Write-Warning "DB Systems query failed for compartment ${compId}: $($_.Exception.Message)" }
        }

        # Autonomous Databases
        if ($IncludeAutonomousDBs) {
            try {
                $adbs = Get-OCIAutonomousDatabases -CompartmentId $compId @commonSplat
                foreach ($adb in $adbs) {
                    $ip = Resolve-OCIResourceIP -ResourceType "AutonomousDB" -Resource $adb
                    $results += [PSCustomObject]@{
                        ResourceType       = "AutonomousDB"
                        Name               = $adb.Name
                        LifecycleState     = $adb.LifecycleState
                        IPAddress          = if ($ip) { $ip } else { "N/A" }
                        PrivateIP          = $adb.PrivateEndpointIp
                        Region             = $adb.Region
                        AvailabilityDomain = "N/A"
                        Shape              = "$($adb.CpuCoreCount) OCPUs"
                        TimeCreated        = $adb.TimeCreated
                        Tags               = ""
                    }
                }
            }
            catch { Write-Warning "Autonomous DB query failed for compartment ${compId}: $($_.Exception.Message)" }
        }

        # Load Balancers
        if ($IncludeLoadBalancers) {
            try {
                $lbs = Get-OCILoadBalancers -CompartmentId $compId @commonSplat
                foreach ($lb in $lbs) {
                    $ip = Resolve-OCIResourceIP -ResourceType "LoadBalancer" -Resource $lb
                    $results += [PSCustomObject]@{
                        ResourceType       = "LoadBalancer"
                        Name               = $lb.Name
                        LifecycleState     = $lb.LifecycleState
                        IPAddress          = if ($ip) { $ip } else { "N/A" }
                        PrivateIP          = "N/A"
                        Region             = $lb.Region
                        AvailabilityDomain = "N/A"
                        Shape              = $lb.ShapeName
                        TimeCreated        = $lb.TimeCreated
                        Tags               = ""
                    }
                }
            }
            catch { Write-Warning "Load Balancer query failed for compartment ${compId}: $($_.Exception.Message)" }
        }
    }

    return $results
}

function Export-OCIDashboardHtml {
    <#
    .SYNOPSIS
        Renders OCI dashboard data into a self-contained HTML file.
    .DESCRIPTION
        Takes the output of Get-OCIDashboard and generates a Bootstrap-based
        HTML report with sortable, searchable, and exportable tables. The report
        uses Bootstrap 5 and Bootstrap-Table for interactive filtering, sorting,
        column toggling, and CSV/JSON export.
    .PARAMETER DashboardData
        Array of PSCustomObject from Get-OCIDashboard containing Compute, DB System,
        Autonomous DB, and Load Balancer details.
    .PARAMETER OutputPath
        File path for the output HTML file. Parent directory must exist.
    .PARAMETER ReportTitle
        Title shown in the report header. Defaults to "OCI Dashboard".
    .PARAMETER TemplatePath
        Optional path to a custom HTML template. If omitted, uses the
        OCI-Dashboard-Template.html in the same directory as this script.
    .EXAMPLE
        $data = Get-OCIDashboard -TenancyId $tenancyId
        Export-OCIDashboardHtml -DashboardData $data -OutputPath "C:\Reports\oci.html"

        Exports the dashboard data to an HTML file using the default template.
    .EXAMPLE
        Export-OCIDashboardHtml -DashboardData $data -OutputPath "$env:TEMP\oci.html" -ReportTitle "Prod OCI"

        Exports with a custom report title.
    .EXAMPLE
        Connect-OCIProfile -Profile "PROD"
        $data = Get-OCIDashboard -TenancyId $tenancyId -Region "us-ashburn-1"
        Export-OCIDashboardHtml -DashboardData $data -OutputPath "C:\Reports\oci.html"
        Start-Process "C:\Reports\oci.html"

        Full pipeline: configure profile, gather, export, and open the report in a browser.
    .OUTPUTS
        System.Void
        Writes an HTML file to the path specified by OutputPath.
    .NOTES
        Author  : jason@wug.ninja
        Version : 1.0.0
        Date    : 2025-07-15
        Requires: PowerShell 5.1+, OCI-Dashboard-Template.html in the script directory.
    .LINK
        https://github.com/jayyx2/WhatsUpGoldPS
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$DashboardData,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$ReportTitle = "OCI Dashboard",
        [string]$TemplatePath
    )

    if (-not $TemplatePath) {
        $TemplatePath = Join-Path $PSScriptRoot "OCI-Dashboard-Template.html"
    }

    if (-not (Test-Path $TemplatePath)) {
        throw "HTML template not found at $TemplatePath"
    }

    $firstObj = $DashboardData | Select-Object -First 1
    $columns = @()
    foreach ($prop in $firstObj.PSObject.Properties) {
        $col = @{
            field      = $prop.Name
            title      = ($prop.Name -creplace '([A-Z])', ' $1').Trim()
            sortable   = $true
            searchable = $true
        }
        if ($prop.Name -eq 'LifecycleState') {
            $col.formatter = 'formatState'
        }
        $columns += $col
    }

    $columnsJson = $columns | ConvertTo-Json -Depth 5 -Compress
    $dataJson    = $DashboardData | ConvertTo-Json -Depth 5 -Compress

    $tableConfig = @"
        columns: $columnsJson,
        data: $dataJson
"@

    $html = Get-Content -Path $TemplatePath -Raw
    $html = $html -replace 'replaceThisHere', $tableConfig
    $html = $html -replace 'ReplaceYourReportNameHere', $ReportTitle
    $html = $html -replace 'ReplaceUpdateTimeHere', (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

    Set-Content -Path $OutputPath -Value $html -Encoding UTF8
    Write-Verbose "OCI Dashboard HTML written to $OutputPath"
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCB3Jbneu9QCSDhz
# GejOopXMsU5MmseSZEmK9EhdkhpewqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCCZ
# akTeTjHjzID4sUy5IiDFmpefhvaGM4Y1iEfD8xbZSjANBgkqhkiG9w0BAQEFAASC
# AgC3Qef3kOaPuPlqwGVcy2tygg8S4oowRkn4EA4f+QANHKJc7N2kAMie6Zt8vbss
# NNbi+8aROqrNFD27lYVD7pgOTYMDjl44kwb0hVLYygGB9RHIjLzscc4MoTfQqjG/
# DJM6/xNBfCgGTFI0I7b3q17/4ztEB6P/0ciWHKtVZ4El8JcT4WV0d0kdKHSupZQX
# kAm2mDR0pU5mHVKFjL56vhG44cDGSlt3/1lIAgZq8xHvf4EXw7wfsF025ShdQJI8
# +AMu1MBCbefQwN2AZy6hMB7PckFoOByWLXQDpdpq7g+YCqgU9WWcbgiXuCLGAdFN
# uRQvLhNnC8sdnZnlljOkVf/eLiq+o2VY7w1UVt/g3RPoEstFLtkPIHmHCnBvJzwp
# UFRBAY6XP67l2iPx8scy07/w6ltp9wpa7PwkXaWrQzlF4Nfupb2ixP9MNa5/EzA1
# 7dMaUXM/f4BOVwbHoC0K+KtWFrMu+8U0JsP0UhZ8+AniKFPPeFUhXQ61Ee4auZTO
# N7CchdO5vstnBoWL+0QLHnPVumYCOvPLh9MlnVfdFs0TlSZiMMg3hJuPOUs9hUX0
# gmuRzlF7MKeqS/4C6WvubOqcDKaKBxRJAgp+EJxjdg4kVZjzNAmxIJgTVJpSY9D+
# H98VYvCH/78DcWNU0KvWW6pde0piUmT6OvbjmB1M/oEWCqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDEyMDM1NDBaMC8GCSqGSIb3DQEJBDEiBCApf7XtGyJ4
# 52Hblm0a1+x0LCnouG+Qzszv568uuCgenDANBgkqhkiG9w0BAQEFAASCAgBj2NPJ
# VsThr8/RkPFKRe6z53J3CoFcXLwXwn5wnNsPVY0xaNlK4he9cupob2DHB6RXIhcL
# BJy/no6WxiLdm4+suR0U9jmUtBEuaUoXcqmJwcVLFsDSP8MSjHrN290k3MM0BAA9
# Ka483IW23++i92M7dCn1n94c1v09pB+JCk7CquE7bwOzKTr8dgSprPMb9SAAZmYq
# /aBH5w+HkmKrsVtBRCQJRIKGGLPBtCQIciriNFJdPUk9BMuD9kxoDlrQggcpLVf0
# 1hTJ9zOrixdzlQM6X38xrWPVRArnReMl1n+hEY0khwNeP1OTfHmHo1W4y5cuo1zd
# 5H5Et6n8b+/TSMn0myAsyzpwGSFyB1FyOwAvqbJaS+HyfjeOid0bFxK7L4aFIXUB
# 5QJJTfYeCdQGAMHy2drzknoS6jQilcr1U9kEzY86oJhgiD9/dfHa7QlS5m52DuU5
# JQkr38669FEXB9yyKOQh/egqNdPbX2VDcd/1ig+m5zbFTnNLRCS/qKGcisM8aKyb
# INu7Iq/EQU3bnXBFibBMPHU9WfVBr1t+uPkcWYIfeooRQHfrERhmhvs18zjdjTJu
# WLv5KypVj+9ZFMKVDspllbEFwgwlhNeUt7Lf6ifdNurLJVmxwkLzNAjmFsAUFRNu
# 1cB7F3z9snThcJfNPlq6azId3jyGbNlfOpEQDA==
# SIG # End signature block
