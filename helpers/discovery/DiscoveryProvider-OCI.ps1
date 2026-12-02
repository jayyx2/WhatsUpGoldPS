<#
.SYNOPSIS
    OCI discovery provider for Oracle Cloud Infrastructure monitoring.

.DESCRIPTION
    Registers an OCI discovery provider that uses the OCI.PSModules
    to discover compute instances, DB systems, autonomous databases,
    and load balancers, then builds a monitor plan.

    Monitor Strategy (Option B -- built-in WUG monitors):
      - Ping Active Monitors for resources with reachable public IPs
      - TCP Active Monitors for resources with known service ports
        (SSH/22 for compute, HTTP/80 and HTTPS/443 for load balancers,
         SQL*Net/1521 for DB systems)
      - Resources without public IPs are included as inventory-only
        items in the discovery plan (for dashboard display)

    OCI REST APIs require HTTP Signature authentication (similar to
    AWS SigV4) which WUG cannot perform natively. Ping/TCP monitors
    require no cloud authentication and work with WUG out of the box.

    OCI Monitoring metrics (CPU, memory, disk, network) are queried
    via OCI.PSModules during discovery and stored as point-in-time
    snapshots in device attributes for dashboard display.

    Authentication:
      OCI uses API key authentication via ~/.oci/config file. The config
      file path and profile name are passed through the credential object.

    Prerequisites:
      1. OCI.PSModules installed (Install-Module OCI.PSModules)
      2. OCI config file (~/.oci/config) with valid API key
      3. Device attribute 'DiscoveryHelper.OCI' = 'true'

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Requires: DiscoveryHelpers.ps1 loaded first, OCI.PSModules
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

# Load OCI helpers
$ociHelperPath = Join-Path (Split-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) -Parent) 'oci\OCIHelpers.ps1'
if (Test-Path $ociHelperPath) {
    . $ociHelperPath
}

# ============================================================================
# OCI Discovery Provider
# ============================================================================

Register-DiscoveryProvider -Name 'OCI' `
    -MatchAttribute 'DiscoveryHelper.OCI' `
    -AuthType 'BearerToken' `
    -DefaultPort 443 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $false `
    -DiscoverScript {
        param($ctx)

        $items = @()
        if ($ctx.Options -and $ctx.Options.RequireCompletePush) {
            throw 'OCI: Strict runner push is blocked because discovery covers only the configured/default region and complete regional and permission coverage is not proven.'
        }
        $strictInventory = [bool]($ctx.Options -and $ctx.Options.RequireCompleteInventory)
        $cred = $ctx.Credential

        # OCI config file and profile
        $configFile = if ($cred.ConfigFile) { $cred.ConfigFile } else { $null }
        $profile    = if ($cred.Profile)    { $cred.Profile }    else { $null }
        $tenancyId  = if ($cred.TenancyId)  { $cred.TenancyId }  else { $ctx.DeviceIP }
        $region     = if ($cred.Region)     { $cred.Region }     else { $null }

        # Validate connection
        try {
            $connectSplat = @{}
            if ($configFile) { $connectSplat['ConfigFile'] = $configFile }
            if ($profile)    { $connectSplat['Profile']    = $profile }
            Connect-OCIProfile @connectSplat
        }
        catch {
            if ($strictInventory) { throw "OCI: Authentication failed: $_" }
            Write-Warning "OCI: Authentication failed: $_"
            return $items
        }

        # Common splat for OCI calls
        $baseSplat = @{}
        if ($configFile) { $baseSplat['ConfigFile'] = $configFile }
        if ($profile)    { $baseSplat['Profile']    = $profile }
        if ($region)     { $baseSplat['Region']     = $region }

        # Discover compartments
        Write-Host "  Discovering OCI tenancy: $tenancyId" -ForegroundColor DarkGray
        $compartments = @()
        try {
            $compSplat = @{ TenancyId = $tenancyId }
            if ($configFile) { $compSplat['ConfigFile'] = $configFile }
            if ($profile)    { $compSplat['Profile']    = $profile }
            if ($region)     { $compSplat['Region']     = $region }
            $compartments = @(Get-OCICompartments @compSplat)
        }
        catch {
            if ($strictInventory) { throw "OCI: Could not list all compartments: $_" }
            Write-Warning "OCI: Could not list compartments: $_"
        }

        # Include root compartment
        $compIds = @($tenancyId)
        foreach ($c in $compartments) { $compIds += $c.CompartmentId }

        Write-Host "  Found $($compIds.Count) compartments (including root)" -ForegroundColor DarkGray

        # Collect metrics if OCI CLI is available (optional enrichment)
        $collectMetrics = [bool](Get-Command oci -ErrorAction SilentlyContinue)
        if ($collectMetrics) {
            Write-Host "  OCI CLI detected -- will collect metrics snapshots" -ForegroundColor DarkGray
        }

        # --- Helper: add Ping monitor for a resource with a public IP ---
        # Returns the item, or $null if no public IP available.
        $addPingMonitor = {
            param($Name, $UniqueKey, $Attributes, $Tags)
            $ip = $Attributes['OCI.IPAddress']
            if (-not $ip -or $ip -eq 'N/A') { return $null }
            New-DiscoveredItem `
                -Name $Name `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'Ping' `
                -MonitorParams @{
                    Timeout      = '3000'
                    RetryCount   = '2'
                    PayloadSize  = '32'
                } `
                -UniqueKey $UniqueKey `
                -Attributes $Attributes `
                -Tags $Tags
        }

        # --- Helper: add TCP port monitor ---
        $addTcpMonitor = {
            param($Name, $Port, $UniqueKey, $Attributes, $Tags)
            $ip = $Attributes['OCI.IPAddress']
            if (-not $ip -or $ip -eq 'N/A') { return $null }
            New-DiscoveredItem `
                -Name $Name `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'TcpIp' `
                -MonitorParams @{
                    Port         = "$Port"
                    Timeout      = '5000'
                    RetryCount   = '1'
                } `
                -UniqueKey $UniqueKey `
                -Attributes $Attributes `
                -Tags $Tags
        }

        # --- Helper: collect metrics and store as attributes ---
        $enrichWithMetrics = {
            param($Attrs, $CompartmentId, $Namespace, $ResourceId, $Region)
            if (-not $collectMetrics) { return }
            try {
                $metricSplat = @{
                    CompartmentId = $CompartmentId
                    Namespace     = $Namespace
                    ResourceId    = $ResourceId
                }
                if ($Region) { $metricSplat['Region'] = $Region }
                $metrics = @(Get-OCIMonitoringMetrics @metricSplat)
                foreach ($m in $metrics) {
                    if ($m.LastValue -and $m.LastValue -ne 'N/A') {
                        $Attrs["OCI.Metric.$($m.MetricName)"] = "$($m.LastValue) $($m.Unit)"
                    }
                }
                if ($metrics.Count -gt 0) {
                    $Attrs['OCI.MetricCount'] = "$($metrics.Count)"
                }
            }
            catch {
                Write-Verbose "OCI: Metrics collection failed for ${ResourceId}: $_"
            }
        }

        # --- Compute Instances ---
        Write-Host "  Querying compute instances..." -ForegroundColor DarkGray
        $allInstances = @()
        foreach ($compId in $compIds) {
            try {
                $instSplat = @{ CompartmentId = $compId } + $baseSplat
                if ($strictInventory) { $instSplat['RequireCompleteInventory'] = $true }
                $instances = @(Get-OCIComputeInstances @instSplat)
                $allInstances += $instances
            }
            catch {
                if ($strictInventory) { throw "OCI: Could not list instances in compartment ${compId}: $_" }
                Write-Verbose "OCI: Could not list instances in compartment ${compId}: $_"
            }
        }

        Write-Host "  Found $($allInstances.Count) compute instances" -ForegroundColor DarkGray

        foreach ($inst in $allInstances) {
            $instName  = $inst.Name
            $instId    = $inst.InstanceId
            $instState = $inst.LifecycleState
            $instShape = $inst.Shape
            $instAD    = $inst.AvailabilityDomain

            $resolvedIp = Resolve-OCIResourceIP -ResourceType 'Compute' -Resource $inst

            $instAttrs = @{
                'DiscoveryHelper.OCI'          = 'true'
                'DiscoveryHelper.OCI.LastRun'   = (Get-Date).ToUniversalTime().ToString('o')
                'OCI.TenancyId'                = $tenancyId
                'OCI.CompartmentId'            = $inst.CompartmentId
                'OCI.InstanceId'               = $instId
                'OCI.Shape'                    = $instShape
                'OCI.AD'                       = $instAD
                'OCI.FaultDomain'              = $inst.FaultDomain
                'OCI.LifecycleState'           = $instState
                'OCI.PublicIP'                 = $inst.PublicIP
                'OCI.PrivateIP'                = $inst.PrivateIP
                'OCI.Region'                   = $inst.Region
                'OCI.TimeCreated'              = $inst.TimeCreated
                'OCI.DeviceType'               = 'Compute'
                'Cloud Type'                   = 'Compute'
                'ComputedDisplayName'          = $instName
                'HostName'                     = $instName
                'Vendor'                       = 'Oracle Cloud'
            }
            if ($resolvedIp) { $instAttrs['OCI.IPAddress'] = $resolvedIp }

            # Collect metrics snapshot
            & $enrichWithMetrics $instAttrs $inst.CompartmentId 'oci_computeagent' $instId $inst.Region

            # Ping monitor (requires public IP)
            $pingItem = & $addPingMonitor `
                "OCI Ping - $instName" `
                "OCI:${tenancyId}:compute:${instId}:active:ping" `
                $instAttrs `
                @('oci', 'compute', $instName, $instAD)
            if ($pingItem) { $items += $pingItem }

            # TCP monitor for SSH (port 22) if public IP available
            $sshItem = & $addTcpMonitor `
                "OCI SSH - $instName" 22 `
                "OCI:${tenancyId}:compute:${instId}:active:ssh" `
                $instAttrs `
                @('oci', 'compute', 'ssh', $instName)
            if ($sshItem) { $items += $sshItem }

            # If no public IP, add an inventory-only item for dashboard
            if (-not $pingItem) {
                $items += New-DiscoveredItem `
                    -Name "OCI Compute (inventory) - $instName" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'Ping' `
                    -MonitorParams @{
                        _InventoryOnly = 'true'
                        _Reason        = 'No public IP'
                    } `
                    -UniqueKey "OCI:${tenancyId}:compute:${instId}:inventory" `
                    -Attributes $instAttrs `
                    -Tags @('oci', 'compute', 'inventory', $instName)
            }
        }

        # --- DB Systems ---
        Write-Host "  Querying DB Systems..." -ForegroundColor DarkGray
        $allDBSystems = @()
        foreach ($compId in $compIds) {
            try {
                $dbSplat = @{ CompartmentId = $compId } + $baseSplat
                $dbs = @(Get-OCIDBSystems @dbSplat)
                $allDBSystems += $dbs
            }
            catch {
                if ($strictInventory) { throw "OCI: Could not list DB systems in compartment ${compId}: $_" }
                Write-Verbose "OCI: Could not list DB systems in compartment ${compId}: $_"
            }
        }

        Write-Host "  Found $($allDBSystems.Count) DB Systems" -ForegroundColor DarkGray

        foreach ($db in $allDBSystems) {
            $dbName  = $db.Name
            $dbId    = $db.DBSystemId
            $dbState = $db.LifecycleState
            $dbShape = $db.Shape
            $dbAD    = $db.AvailabilityDomain

            $resolvedIp = Resolve-OCIResourceIP -ResourceType 'DBSystem' -Resource $db

            $dbAttrs = @{
                'DiscoveryHelper.OCI'          = 'true'
                'DiscoveryHelper.OCI.LastRun'   = (Get-Date).ToUniversalTime().ToString('o')
                'OCI.TenancyId'                = $tenancyId
                'OCI.CompartmentId'            = $db.CompartmentId
                'OCI.DBSystemId'               = $dbId
                'OCI.Shape'                    = $dbShape
                'OCI.AD'                       = $dbAD
                'OCI.LifecycleState'           = $dbState
                'OCI.Edition'                  = $db.DatabaseEdition
                'OCI.CpuCoreCount'             = $db.CpuCoreCount
                'OCI.DataStorageSizeInGBs'     = $db.DataStorageSizeInGBs
                'OCI.NodeCount'                = $db.NodeCount
                'OCI.DiskRedundancy'           = $db.DiskRedundancy
                'OCI.LicenseModel'             = $db.LicenseModel
                'OCI.Version'                  = $db.Version
                'OCI.Hostname'                 = $db.Hostname
                'OCI.Domain'                   = $db.Domain
                'OCI.Region'                   = $db.Region
                'OCI.TimeCreated'              = $db.TimeCreated
                'OCI.DeviceType'               = 'DBSystem'
                'Cloud Type'                   = 'DBSystem'
                'ComputedDisplayName'          = $dbName
                'HostName'                     = $dbName
                'Vendor'                       = 'Oracle Cloud'
            }
            if ($resolvedIp) { $dbAttrs['OCI.IPAddress'] = $resolvedIp }

            # Collect metrics snapshot
            & $enrichWithMetrics $dbAttrs $db.CompartmentId 'oci_database' $dbId $db.Region

            # Ping monitor
            $pingItem = & $addPingMonitor `
                "OCI Ping - $dbName" `
                "OCI:${tenancyId}:dbsystem:${dbId}:active:ping" `
                $dbAttrs `
                @('oci', 'dbsystem', $dbName, $dbAD)
            if ($pingItem) { $items += $pingItem }

            # TCP monitor for SQL*Net (port 1521)
            $sqlItem = & $addTcpMonitor `
                "OCI SQL*Net - $dbName" 1521 `
                "OCI:${tenancyId}:dbsystem:${dbId}:active:sqlnet" `
                $dbAttrs `
                @('oci', 'dbsystem', 'sqlnet', $dbName)
            if ($sqlItem) { $items += $sqlItem }

            if (-not $pingItem) {
                $items += New-DiscoveredItem `
                    -Name "OCI DB (inventory) - $dbName" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'Ping' `
                    -MonitorParams @{
                        _InventoryOnly = 'true'
                        _Reason        = 'No reachable IP'
                    } `
                    -UniqueKey "OCI:${tenancyId}:dbsystem:${dbId}:inventory" `
                    -Attributes $dbAttrs `
                    -Tags @('oci', 'dbsystem', 'inventory', $dbName)
            }
        }

        # --- Autonomous Databases ---
        Write-Host "  Querying Autonomous Databases..." -ForegroundColor DarkGray
        $allADBs = @()
        foreach ($compId in $compIds) {
            try {
                $adbSplat = @{ CompartmentId = $compId } + $baseSplat
                $adbs = @(Get-OCIAutonomousDatabases @adbSplat)
                $allADBs += $adbs
            }
            catch {
                if ($strictInventory) { throw "OCI: Could not list autonomous DBs in compartment ${compId}: $_" }
                Write-Verbose "OCI: Could not list autonomous DBs in compartment ${compId}: $_"
            }
        }

        Write-Host "  Found $($allADBs.Count) Autonomous Databases" -ForegroundColor DarkGray

        foreach ($adb in $allADBs) {
            $adbName     = $adb.Name
            $adbId       = $adb.AutonomousDbId
            $adbState    = $adb.LifecycleState
            $adbWorkload = $adb.DbWorkload

            $resolvedIp = Resolve-OCIResourceIP -ResourceType 'AutonomousDB' -Resource $adb

            $adbAttrs = @{
                'DiscoveryHelper.OCI'          = 'true'
                'DiscoveryHelper.OCI.LastRun'   = (Get-Date).ToUniversalTime().ToString('o')
                'OCI.TenancyId'                = $tenancyId
                'OCI.CompartmentId'            = $adb.CompartmentId
                'OCI.AutonomousDbId'           = $adbId
                'OCI.DbWorkload'               = $adbWorkload
                'OCI.LifecycleState'           = $adbState
                'OCI.CpuCoreCount'             = $adb.CpuCoreCount
                'OCI.DataStorageSizeInTBs'     = $adb.DataStorageSizeInTBs
                'OCI.IsFreeTier'               = $adb.IsFreeTier
                'OCI.LicenseModel'             = $adb.LicenseModel
                'OCI.DbVersion'                = $adb.DbVersion
                'OCI.IsAutoScalingEnabled'     = $adb.IsAutoScalingEnabled
                'OCI.IsDedicated'              = $adb.IsDedicated
                'OCI.PrivateEndpointIp'        = $adb.PrivateEndpointIp
                'OCI.Region'                   = $adb.Region
                'OCI.TimeCreated'              = $adb.TimeCreated
                'OCI.DeviceType'               = 'AutonomousDB'
                'Cloud Type'                   = 'AutonomousDB'
                'ComputedDisplayName'          = $adbName
                'HostName'                     = $adbName
                'Vendor'                       = 'Oracle Cloud'
            }
            if ($resolvedIp) { $adbAttrs['OCI.IPAddress'] = $resolvedIp }

            # Collect metrics snapshot
            & $enrichWithMetrics $adbAttrs $adb.CompartmentId 'oci_autonomous_database' $adbId $adb.Region

            # Autonomous DBs typically have private endpoints only -- TCP 1522 if reachable
            $tcpItem = & $addTcpMonitor `
                "OCI ADB Port - $adbName" 1522 `
                "OCI:${tenancyId}:adb:${adbId}:active:tcp" `
                $adbAttrs `
                @('oci', 'autonomousdb', 'tcp', $adbName)
            if ($tcpItem) { $items += $tcpItem }

            # Inventory item (most ADBs have private endpoints only)
            if (-not $tcpItem) {
                $items += New-DiscoveredItem `
                    -Name "OCI ADB (inventory) - $adbName" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'Ping' `
                    -MonitorParams @{
                        _InventoryOnly = 'true'
                        _Reason        = 'Private endpoint only'
                    } `
                    -UniqueKey "OCI:${tenancyId}:adb:${adbId}:inventory" `
                    -Attributes $adbAttrs `
                    -Tags @('oci', 'autonomousdb', 'inventory', $adbName)
            }
        }

        # --- Load Balancers ---
        Write-Host "  Querying Load Balancers..." -ForegroundColor DarkGray
        $allLBs = @()
        foreach ($compId in $compIds) {
            try {
                $lbSplat = @{ CompartmentId = $compId } + $baseSplat
                $lbs = @(Get-OCILoadBalancers @lbSplat)
                $allLBs += $lbs
            }
            catch {
                if ($strictInventory) { throw "OCI: Could not list load balancers in compartment ${compId}: $_" }
                Write-Verbose "OCI: Could not list load balancers in compartment ${compId}: $_"
            }
        }

        Write-Host "  Found $($allLBs.Count) Load Balancers" -ForegroundColor DarkGray

        foreach ($lb in $allLBs) {
            $lbName  = $lb.Name
            $lbId    = $lb.LoadBalancerId
            $lbState = $lb.LifecycleState
            $lbShape = $lb.ShapeName

            $resolvedIp = Resolve-OCIResourceIP -ResourceType 'LoadBalancer' -Resource $lb

            $lbAttrs = @{
                'DiscoveryHelper.OCI'          = 'true'
                'DiscoveryHelper.OCI.LastRun'   = (Get-Date).ToUniversalTime().ToString('o')
                'OCI.TenancyId'                = $tenancyId
                'OCI.CompartmentId'            = $lb.CompartmentId
                'OCI.LoadBalancerId'           = $lbId
                'OCI.Shape'                    = $lbShape
                'OCI.LifecycleState'           = $lbState
                'OCI.IsPrivate'                = $lb.IsPrivate
                'OCI.PrimaryIP'                = $lb.PrimaryIP
                'OCI.AllIPs'                   = $lb.AllIPs
                'OCI.BackendSetCount'          = $lb.BackendSetCount
                'OCI.ListenerCount'            = $lb.ListenerCount
                'OCI.Region'                   = $lb.Region
                'OCI.TimeCreated'              = $lb.TimeCreated
                'OCI.DeviceType'               = 'LoadBalancer'
                'Cloud Type'                   = 'LoadBalancer'
                'ComputedDisplayName'          = $lbName
                'HostName'                     = $lbName
                'Vendor'                       = 'Oracle Cloud'
            }
            if ($resolvedIp) { $lbAttrs['OCI.IPAddress'] = $resolvedIp }

            # Collect metrics snapshot
            & $enrichWithMetrics $lbAttrs $lb.CompartmentId 'oci_lbaas' $lbId $lb.Region

            # Ping monitor for public LBs
            $pingItem = & $addPingMonitor `
                "OCI Ping - $lbName" `
                "OCI:${tenancyId}:lb:${lbId}:active:ping" `
                $lbAttrs `
                @('oci', 'loadbalancer', $lbName, $lbShape)
            if ($pingItem) { $items += $pingItem }

            # TCP monitors for HTTP/HTTPS
            $httpItem = & $addTcpMonitor `
                "OCI HTTP - $lbName" 80 `
                "OCI:${tenancyId}:lb:${lbId}:active:http" `
                $lbAttrs `
                @('oci', 'loadbalancer', 'http', $lbName)
            if ($httpItem) { $items += $httpItem }

            $httpsItem = & $addTcpMonitor `
                "OCI HTTPS - $lbName" 443 `
                "OCI:${tenancyId}:lb:${lbId}:active:https" `
                $lbAttrs `
                @('oci', 'loadbalancer', 'https', $lbName)
            if ($httpsItem) { $items += $httpsItem }

            if (-not $pingItem) {
                $items += New-DiscoveredItem `
                    -Name "OCI LB (inventory) - $lbName" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'Ping' `
                    -MonitorParams @{
                        _InventoryOnly = 'true'
                        _Reason        = 'Private load balancer'
                    } `
                    -UniqueKey "OCI:${tenancyId}:lb:${lbId}:inventory" `
                    -Attributes $lbAttrs `
                    -Tags @('oci', 'loadbalancer', 'inventory', $lbName)
            }
        }

        # --- Summary ---
        $monitorItems = @($items | Where-Object { -not $_.MonitorParams._InventoryOnly })
        $inventoryItems = @($items | Where-Object { $_.MonitorParams._InventoryOnly })
        Write-Host "  Plan: $($monitorItems.Count) monitors, $($inventoryItems.Count) inventory-only" -ForegroundColor DarkGray

        return $items
    }

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCKGwP4VEwVUR0f
# gO5OlXtyV4avvNDWDUNm88hs8AfzbqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAz
# 5ZdAHNsHkj+txv0KNfXcTuKjhF7rr7J5WP1z97jShDANBgkqhkiG9w0BAQEFAASC
# AgDciqt1zkwgt0LMd7wi7QOcuwjO/j2sB+bDf8qm8Eog07v8Ab0s3q+mEQCk3XNT
# QhDQK5C+V7w3T+fS5hb+gFkuCkT3IxEXHuxL2cCrAuxKT8J0p4cmyzD9f3IRIRg3
# VA2aUKhLKfuKcmlKfBqQIvtMBTXXpSdIzbXVyH6RcnmsqF++S6CL+OTQbvtsWJf7
# iHGpSARRBj1l0L/Ne645oKH4eQFJea0ouil1wZc6S/AG17NF0U1REMtvUFsqn15U
# 7WNdsGBEnaLGfR1vAbJoH+9vYY4TuasPi4K3wgX/fYt65RWTSyiuwQHR74sy4Yjj
# 8uDBmnrpr3I1IwkzuvRrhnZZP2P5nLJMiSajtvKX7BklVFWCcj++L13uIBLYpMD8
# qTwK5gJahHz6Gua3ZEhu4M3tcdApeIE8rE0eOgS+gU1DoMpiibedJI4WTix9z7Ju
# NaMDShharCAh4rmS0DoyAe82fDyIXZASIbGrTouYqO/n0HvRgjGlAaQVdXKztFUb
# es6voJx1UR2DU3n22yNWNHKr9K/LXOqjf9cbZGtKTk9B5bpzdjSBAC+M9ELxl1Cf
# 283a7GqMaGVN1D6QO9IxwcvPrvOmfWpAyghdf+lfOo5+xEBU/VoGvB7RBXK6HWZI
# apQt3pum138TWoaqV5En0WrrNH5HO5IIfR8SaP1iWBRSz6GCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDEyMDM1NDNaMC8GCSqGSIb3DQEJBDEiBCDD7lEotFfd
# pKWWGJ1CKHKpQULO1oZ3rzq3pJIcCcZAYTANBgkqhkiG9w0BAQEFAASCAgADxCVa
# 5TxbdUFVkNxaW3nzzpNQJ7dCZOlHXvTwX2LFlvlGcHwmFxWLXLovoPZHOzcx9rJQ
# U+sbKeJOpjc6H9D5PgZ5/9m+EHUUlnXiDhIV1oiuD4H0DyqFbG6c7AcAI+k1g/df
# wh2Np90kmaBOn6ewIeYAlHyag0igtS42kIhqMivYU10hAlSZc6FIwnJXB2r2w6nJ
# 1gh1Req57oaBaJCHtzexc1gCORBm/KA6N1bJoKfBSlDTewHXddweA4nDSH1Iqi+H
# QYJ3ZoonW9wIM7T0AD/3Y9sgbqDhdVK9UjSKAHSkO5PJttJw1dJcM0+lIFDaB4NN
# FdXaaRzoX1xpaR7bHSapulk/ik+Rp7q5GUz5uPt30Fggx6jAhEGmNAVE3lFGayE9
# H5vKtLd1MK5pWDhKNhs1YwN6ewi/ybOpUXjV86EMHKR3HZ5keao7IgrJk2sLFbzG
# PSYsdBcvMSEXVyfOISN85EfLjgGUQf9tkNwOiZ9TLnHMiF/HrvFloeG0DdQyUjTc
# BQ8sCFu7l7QKYPGix4omtaz4XQMGVo3bvCljS+AXdiKN+99maJNTqitm76b3DDrC
# i/cKPqkK01JhyhOZ95EEt1zSo/Ptov2wUhAyHB+kCwhgzC1tl5roGVSYpxUnhIda
# cdx8MZrbTpolNzKXGIsdKLReM2RQTht3iFK4IA==
# SIG # End signature block
