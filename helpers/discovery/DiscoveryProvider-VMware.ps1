<#
.SYNOPSIS
    VMware vSphere discovery provider for infrastructure monitoring.

.DESCRIPTION
    Registers a VMware discovery provider that discovers ESXi hosts and
    virtual machines, then builds a monitor plan suitable for WhatsUp Gold
    REST API monitors or standalone use.

    Two collection methods:
      [1] VMware PowerCLI -- uses Connect-VIServer, Get-VMHost, Get-VM, etc.
      [2] REST API direct -- zero external dependencies, uses vCenter REST API

    The method is selected by the caller via Credential.UseRestApi = $true/$false.

    Discovery discovers:
      - ESXi hosts (IP, CPU, Memory, Storage, Version, Power State)
      - Virtual machines (IP, CPU, Memory, Guest OS, Tools Status)

    Authentication:
      PSCredential (username + password) stored in DPAPI vault.
      For WUG monitors, each device can be polled via standard SNMP/WMI
      or via custom REST API monitors pointing at vCenter API.

    Prerequisites:
      Module mode: VMware PowerCLI installed
      REST mode: No external dependencies (vSphere 6.5+ required)

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Requires: DiscoveryHelpers.ps1 loaded first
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

# Ensure VMwareHelpers is available
$vmwareHelpersPath = Join-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) '..\vmware\VMwareHelpers.ps1'
if (Test-Path $vmwareHelpersPath) {
    . $vmwareHelpersPath
}

# ============================================================================
# VMware Discovery Provider
# ============================================================================

Register-DiscoveryProvider -Name 'VMware' `
    -MatchAttribute 'DiscoveryHelper.VMware' `
    -AuthType 'BasicAuth' `
    -DefaultPort 443 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $true `
    -DiscoverScript {
        param($ctx)

        $items = @()
        $deviceIP   = $ctx.DeviceIP
        $ignoreCert = if ($ctx.IgnoreCertErrors) { '1' } else { '0' }
        $inventoryEvidence = New-Object System.Collections.Generic.List[object]
        $failedInventoryApiCalls = 0
        $targetCompleteness = @{
            Target = "$deviceIP"
            Complete = $false
            PagingVerified = $false
            FailedApiCalls = 0
            InventoryLists = @()
        }
        if (-not ($global:VMwareDiscoveryCompletenessByTarget -is [hashtable])) {
            $global:VMwareDiscoveryCompletenessByTarget = @{}
        }
        $global:VMwareDiscoveryCompletenessByTarget[$deviceIP] = $targetCompleteness

        # --- Resolve credential ---
        $cred = $null
        if ($ctx.Credential -and $ctx.Credential.PSCredential -and $ctx.Credential.PSCredential -is [PSCredential]) {
            $cred = $ctx.Credential.PSCredential
        }
        elseif ($ctx.Credential -and $ctx.Credential.Username -and $ctx.Credential.Password) {
            $secPwd = ConvertTo-SecureString $ctx.Credential.Password -AsPlainText -Force
            $cred = [PSCredential]::new($ctx.Credential.Username, $secPwd)
        }
        elseif ($ctx.Credential -and $ctx.Credential -is [PSCredential]) {
            $cred = $ctx.Credential
        }

        if (-not $cred) {
            Write-Warning "No valid VMware credential available."
            return $items
        }

        # Determine collection method
        $useRest = $false
        if ($ctx.Credential -and $ctx.Credential.UseRestApi) {
            $useRest = $ctx.Credential.UseRestApi
        }

        # ================================================================
        # Phase 1: Connect and enumerate
        # ================================================================
        $hostMap = @{}   # hostName -> @{ IP; Cluster; PowerState; Version; Build; ... }
        $vmMap   = @{}   # vmName -> @{ IP; ESXiHost; PowerState; GuestOS; ... }

        if ($useRest) {
            # --- REST API mode ---
            try {
                Write-Host "  Connecting to vCenter REST API at $deviceIP..." -ForegroundColor DarkGray
                $connParams = @{
                    Server     = $deviceIP
                    Credential = $cred
                    Port       = $ctx.Port
                    IgnoreSSLErrors = ($ignoreCert -eq '1')
                }
                Connect-VMwareREST @connParams
                Write-Host "  Connected to vCenter REST API." -ForegroundColor DarkGray
            }
            catch {
                $failedInventoryApiCalls++
                $targetCompleteness.FailedApiCalls = $failedInventoryApiCalls
                Write-Warning "Failed to connect to VMware REST API $deviceIP : $_"
                return $items
            }

            try {
                # ----------------------------------------------------------
                # Step 1: Enumerate ESXi hosts
                # ----------------------------------------------------------
                Write-Host "  Enumerating ESXi hosts..." -ForegroundColor DarkGray
                $esxiHosts = @(Get-VMwareHostsREST)
                $inventoryEvidence.Add(@{ Entity = 'Hosts'; Count = $esxiHosts.Count; PagingVerified = $false })
                Write-Host "  Found $($esxiHosts.Count) ESXi host(s)." -ForegroundColor DarkGray

                # Build hostId -> hostName lookup
                $hostIdToName = @{}
                foreach ($esxi in $esxiHosts) {
                    $hostIdToName[$esxi.HostId] = $esxi.Name
                }

                # ----------------------------------------------------------
                # Step 2: Resolve cluster-to-host membership
                # ----------------------------------------------------------
                Write-Host "  Resolving cluster membership..." -ForegroundColor DarkGray
                $clusterHostMap = @{}  # hostName -> clusterName
                try {
                    $clusters = @(Get-VMwareClustersREST)
                    $inventoryEvidence.Add(@{ Entity = 'Clusters'; Count = $clusters.Count; PagingVerified = $false })
                    foreach ($c in $clusters) {
                        try {
                            $cHosts = @(Invoke-VMwareREST -Path "/api/vcenter/host?clusters=$($c.ClusterId)")
                            foreach ($ch in $cHosts) {
                                $hName = "$($ch.name)"
                                if ($hName) { $clusterHostMap[$hName] = "$($c.Name)" }
                            }
                        }
                        catch { $failedInventoryApiCalls++ }
                    }
                    Write-Host "  Found $($clusters.Count) cluster(s)." -ForegroundColor DarkGray
                }
                catch {
                    $failedInventoryApiCalls++
                    Write-Host "  No cluster info available." -ForegroundColor DarkGray
                }

                # ----------------------------------------------------------
                # Step 3: Build host entries with cluster + DNS IP
                # ----------------------------------------------------------
                foreach ($esxi in $esxiHosts) {
                    Write-Host "    Host: $($esxi.Name)" -ForegroundColor DarkGray
                    # Resolve management IP via DNS
                    $mgmtIP = $null
                    try {
                        $resolved = [System.Net.Dns]::GetHostAddresses($esxi.Name) |
                            Where-Object { $_.AddressFamily -eq 'InterNetwork' } |
                            Select-Object -First 1
                        if ($resolved) { $mgmtIP = $resolved.IPAddressToString }
                    }
                    catch { }

                    $clusterName = if ($clusterHostMap.ContainsKey($esxi.Name)) { $clusterHostMap[$esxi.Name] } else { 'N/A' }

                    $hostMap[$esxi.Name] = @{
                        IP          = $mgmtIP
                        Cluster     = $clusterName
                        PowerState  = "$($esxi.PowerState)"
                        Version     = 'N/A'
                        Build       = 'N/A'
                        CpuSockets  = 'N/A'
                        CpuCores    = 'N/A'
                        MemTotalGB  = 'N/A'
                        Manufacturer= 'N/A'
                        Model       = 'N/A'
                    }
                }

                # ----------------------------------------------------------
                # Step 4: Build VM-to-host mapping (query VMs per host)
                # ----------------------------------------------------------
                Write-Host "  Mapping VMs to ESXi hosts..." -ForegroundColor DarkGray
                $vmIdToHost = @{}  # vmMoRef -> hostName
                foreach ($esxi in $esxiHosts) {
                    try {
                        $hostVMs = @(Invoke-VMwareREST -Path "/api/vcenter/vm?hosts=$($esxi.HostId)")
                        foreach ($hv in $hostVMs) {
                            $vmIdToHost["$($hv.vm)"] = $esxi.Name
                        }
                        Write-Host "    $($esxi.Name): $($hostVMs.Count) VM(s)" -ForegroundColor DarkGray
                    }
                    catch {
                        $failedInventoryApiCalls++
                        Write-Host "    $($esxi.Name): error querying VMs" -ForegroundColor DarkYellow
                    }
                }

                # ----------------------------------------------------------
                # Step 5: Discover VMs with full details
                # ----------------------------------------------------------
                Write-Host "  Enumerating VMs..." -ForegroundColor DarkGray
                $allVMs = @(Get-VMwareVMsREST)
                $inventoryEvidence.Add(@{ Entity = 'VMs'; Count = $allVMs.Count; PagingVerified = $false })
                $vmTotal = $allVMs.Count
                Write-Host "  Found $vmTotal VM(s). Resolving details (this may take a while)..." -ForegroundColor DarkGray
                $vmCount = 0
                foreach ($vm in $allVMs) {
                    $vmCount++
                    if ($vmCount % 50 -eq 0 -or $vmCount -eq $vmTotal) {
                        Write-Host "    VM $vmCount / $vmTotal ..." -ForegroundColor DarkGray
                    }
                    $vmDetail = Get-VMwareVMDetailREST -VMId $vm.VMId -VMName $vm.Name
                    $vmIP = $vmDetail.IPAddress
                    if (-not $vmIP) { $vmIP = $null }

                    # Look up host + cluster from our mappings
                    $vmHostName = if ($vmIdToHost.ContainsKey($vm.VMId)) { $vmIdToHost[$vm.VMId] } else { 'N/A' }
                    $vmCluster = if ($vmHostName -ne 'N/A' -and $clusterHostMap.ContainsKey($vmHostName)) { $clusterHostMap[$vmHostName] } else { 'N/A' }

                    $vmMap[$vm.Name] = @{
                        IP         = $vmIP
                        ESXiHost   = $vmHostName
                        Cluster    = $vmCluster
                        PowerState = "$($vmDetail.PowerState)"
                        GuestOS    = "$($vmDetail.GuestOS)"
                        ToolsStatus= "$($vmDetail.ToolsStatus)"
                        NumCPU     = "$($vmDetail.NumCPU)"
                        MemoryGB   = "$($vmDetail.MemoryGB)"
                        DiskCount  = "$($vmDetail.DiskCount)"
                        NicCount   = "$($vmDetail.NicCount)"
                    }
                }
            }
            catch {
                $failedInventoryApiCalls++
                Write-Warning "Error during VMware REST enumeration: $_"
            }
            finally {
                Write-Host "  Disconnecting from vCenter REST API..." -ForegroundColor DarkGray
                try { Disconnect-VMwareREST } catch { }
            }
        }
        else {
            # --- PowerCLI module mode ---
            try {
                $connParams = @{
                    Server     = $deviceIP
                    Credential = $cred
                    Port       = $ctx.Port
                }
                if ($ignoreCert -eq '1') {
                    Set-PowerCLIConfiguration -InvalidCertificateAction Ignore -Confirm:$false -Scope Session -ErrorAction SilentlyContinue | Out-Null
                }
                $viConn = Connect-VIServer @connParams -ErrorAction Stop
                Write-Verbose "Connected to VMware: $deviceIP ($($viConn.ProductLine) $($viConn.Version))"
            }
            catch {
                $failedInventoryApiCalls++
                $targetCompleteness.FailedApiCalls = $failedInventoryApiCalls
                Write-Warning "Failed to connect to VMware $deviceIP : $_"
                return $items
            }

            try {
                # Discover ESXi hosts
                $esxiHosts = Get-VMHost -ErrorAction Stop
                $inventoryEvidence.Add(@{ Entity = 'Hosts'; Count = @($esxiHosts).Count; PagingVerified = $false })
                foreach ($esxi in $esxiHosts) {
                    $mgmtIP = $null
                    try {
                        $mgmtIP = (Get-VMHostNetworkAdapter -VMHost $esxi -VMKernel -ErrorAction SilentlyContinue |
                            Where-Object { $_.ManagementTrafficEnabled } | Select-Object -First 1).IP
                    }
                    catch { }
                    if (-not $mgmtIP) { $mgmtIP = $null }

                    $clusterName = if ($esxi.Parent -and $esxi.Parent.GetType().Name -eq 'ClusterImpl') {
                        "$($esxi.Parent.Name)"
                    } else { 'N/A' }

                    $hostMap[$esxi.Name] = @{
                        IP          = $mgmtIP
                        Cluster     = $clusterName
                        PowerState  = "$($esxi.PowerState)"
                        Version     = "$($esxi.Version)"
                        Build       = "$($esxi.Build)"
                        CpuSockets  = "$($esxi.ExtensionData.Hardware.CpuInfo.NumCpuPackages)"
                        CpuCores    = "$($esxi.ExtensionData.Hardware.CpuInfo.NumCpuCores)"
                        MemTotalGB  = "$([math]::Round($esxi.MemoryTotalGB, 2))"
                        Manufacturer= "$($esxi.Manufacturer)"
                        Model       = "$($esxi.Model)"
                    }
                }

                # Discover VMs
                $allVMs = Get-VM -ErrorAction Stop
                $inventoryEvidence.Add(@{ Entity = 'VMs'; Count = @($allVMs).Count; PagingVerified = $false })
                foreach ($vm in $allVMs) {
                    $vmIP = $null
                    try {
                        $guest = $vm | Get-VMGuest -ErrorAction SilentlyContinue
                        $vmIP = $guest.IPAddress | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' } | Select-Object -First 1
                    }
                    catch { }

                    $vmHost = "$($vm.VMHost.Name)"
                    $clusterName = if ($vm.VMHost.Parent -and $vm.VMHost.Parent.GetType().Name -eq 'ClusterImpl') {
                        "$($vm.VMHost.Parent.Name)"
                    } else { 'N/A' }

                    $vmMap[$vm.Name] = @{
                        IP         = $vmIP
                        ESXiHost   = $vmHost
                        Cluster    = $clusterName
                        PowerState = "$($vm.PowerState)"
                        GuestOS    = "$($vm.ExtensionData.Config.GuestFullName)"
                        ToolsStatus= "$($vm.ExtensionData.Guest.ToolsStatus)"
                        NumCPU     = "$($vm.NumCpu)"
                        MemoryGB   = "$($vm.MemoryGB)"
                        DiskCount  = "$(@($vm | Get-HardDisk -ErrorAction SilentlyContinue).Count)"
                        NicCount   = "$(@($vm | Get-NetworkAdapter -ErrorAction SilentlyContinue).Count)"
                    }
                }
            }
            catch {
                $failedInventoryApiCalls++
                Write-Warning "Error during VMware enumeration: $_"
            }
            finally {
                try { Disconnect-VIServer -Server $deviceIP -Confirm:$false -ErrorAction SilentlyContinue } catch { }
            }
        }

        $targetCompleteness.InventoryLists = @($inventoryEvidence.ToArray())
        $targetCompleteness.FailedApiCalls = $failedInventoryApiCalls
        $targetCompleteness.PagingVerified = (
            $inventoryEvidence.Count -gt 0 -and
            @($inventoryEvidence | Where-Object { -not $_.PagingVerified }).Count -eq 0
        )
        $targetCompleteness.Complete = (
            $targetCompleteness.PagingVerified -and
            $targetCompleteness.FailedApiCalls -eq 0
        )
        $global:VMwareDiscoveryCompletenessByTarget[$deviceIP] = $targetCompleteness

        Write-Host "  Topology: $($hostMap.Count) ESXi host(s), $($vmMap.Count) VM(s)" -ForegroundColor DarkGray

        # ================================================================
        # Phase 2: Build discovery plan
        # ================================================================
        $baseAttrs = @{
            'VMware.vCenter'    = $deviceIP
            'VMware.Port'       = [string]$ctx.Port
            'DiscoveryHelper.VMware' = 'true'
            'DiscoveryHelper.VMware.LastRun' = (Get-Date).ToUniversalTime().ToString('o')
        }

        # --- vCenter device (the API entry point) ---
        $vcAttrs = $baseAttrs.Clone()
        $vcAttrs['VMware.DeviceType'] = 'vCenter'

        $items += New-DiscoveredItem `
            -Name 'VMware - vCenter Status' `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'PowerShell' `
            -MonitorParams @{
                Description = 'Monitors vCenter connectivity and service health'
            } `
            -UniqueKey "VMware:vcenter:active:status" `
            -Attributes $vcAttrs `
            -Tags @('vmware', 'vcenter')

        # --- Per-Host items ---
        foreach ($hostName in @($hostMap.Keys | Sort-Object)) {
            $hostInfo = $hostMap[$hostName]
            $hostIP   = $hostInfo.IP

            $hostAttrs = $baseAttrs.Clone()
            $hostAttrs['VMware.DeviceType'] = 'ESXiHost'
            $hostAttrs['VMware.HostName']   = $hostName
            $hostAttrs['VMware.Cluster']    = $hostInfo.Cluster
            $hostAttrs['VMware.PowerState'] = $hostInfo.PowerState
            $hostAttrs['VMware.Version']    = $hostInfo.Version
            $hostAttrs['VMware.Build']      = $hostInfo.Build
            if ($hostIP) { $hostAttrs['VMware.HostIP'] = $hostIP }

            $items += New-DiscoveredItem `
                -Name 'VMware - ESXi Host Status' `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'PowerShell' `
                -MonitorParams @{
                    Description = "Monitors ESXi host $hostName connectivity"
                } `
                -UniqueKey "VMware:host:${hostName}:active:status" `
                -Attributes $hostAttrs `
                -Tags @('vmware', 'esxi', $hostName, $(if ($hostIP) { $hostIP } else { 'no-ip' }))

            $hostPerfMonitors = @(
                @{ Name = 'VMware - Host CPU';    Key = 'cpu' }
                @{ Name = 'VMware - Host Memory'; Key = 'memory' }
                @{ Name = 'VMware - Host Network'; Key = 'network' }
                @{ Name = 'VMware - Host Disk';   Key = 'disk' }
            )
            foreach ($pm in $hostPerfMonitors) {
                $items += New-DiscoveredItem `
                    -Name $pm.Name `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'PowerShell' `
                    -MonitorParams @{
                        Description = "$($pm.Name) for host $hostName"
                    } `
                    -UniqueKey "VMware:host:${hostName}:perf:$($pm.Key)" `
                    -Attributes $hostAttrs `
                    -Tags @('vmware', 'esxi', $hostName, $(if ($hostIP) { $hostIP } else { 'no-ip' }))
            }
        }

        # --- Per-VM items ---
        foreach ($vmName in @($vmMap.Keys | Sort-Object)) {
            $vmInfo = $vmMap[$vmName]
            $vmIP   = $vmInfo.IP

            $vmAttrs = $baseAttrs.Clone()
            $vmAttrs['VMware.DeviceType']  = 'VM'
            $vmAttrs['VMware.VMName']      = $vmName
            $vmAttrs['VMware.ESXiHost']    = $vmInfo.ESXiHost
            $vmAttrs['VMware.Cluster']     = $vmInfo.Cluster
            $vmAttrs['VMware.PowerState']  = $vmInfo.PowerState
            $vmAttrs['VMware.GuestOS']     = $vmInfo.GuestOS
            $vmAttrs['VMware.ToolsStatus'] = $vmInfo.ToolsStatus
            $vmAttrs['VMware.NumCPU']      = $vmInfo.NumCPU
            $vmAttrs['VMware.MemoryGB']    = $vmInfo.MemoryGB
            if ($vmInfo.DiskCount) { $vmAttrs['VMware.DiskCount'] = $vmInfo.DiskCount }
            if ($vmInfo.NicCount)  { $vmAttrs['VMware.NicCount']  = $vmInfo.NicCount }
            if ($vmIP) { $vmAttrs['VMware.VMIP'] = $vmIP }

            $items += New-DiscoveredItem `
                -Name 'VMware - VM Status' `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'PowerShell' `
                -MonitorParams @{
                    Description = "Monitors VM $vmName power state"
                } `
                -UniqueKey "VMware:vm:${vmName}:active:status" `
                -Attributes $vmAttrs `
                -Tags @('vmware', 'vm', $vmName, $(if ($vmIP) { $vmIP } else { 'no-ip' }), $vmInfo.ESXiHost)

            $vmPerfMonitors = @(
                @{ Name = 'VMware - VM CPU';     Key = 'cpu' }
                @{ Name = 'VMware - VM Memory';  Key = 'memory' }
                @{ Name = 'VMware - VM Network'; Key = 'network' }
                @{ Name = 'VMware - VM Disk';    Key = 'disk' }
            )
            foreach ($pm in $vmPerfMonitors) {
                $items += New-DiscoveredItem `
                    -Name $pm.Name `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'PowerShell' `
                    -MonitorParams @{
                        Description = "$($pm.Name) for VM $vmName"
                    } `
                    -UniqueKey "VMware:vm:${vmName}:perf:$($pm.Key)" `
                    -Attributes $vmAttrs `
                    -Tags @('vmware', 'vm', $vmName, $(if ($vmIP) { $vmIP } else { 'no-ip' }), $vmInfo.ESXiHost)
            }
        }

        $cred = $null; $secPwd = $null
        return $items
    }

# ==============================================================================
# Export-VMwareDiscoveryDashboardHtml
# ==============================================================================
function Export-VMwareDiscoveryDashboardHtml {
    <#
    .SYNOPSIS
        Generates a VMware dashboard HTML file from live vSphere data.
    .DESCRIPTION
        Reads the VMware dashboard template from the discovery directory,
        injects column definitions and row data as JSON, and writes the
        final HTML to OutputPath. Uses the same template as the standalone
        VMware dashboard but sourced from the discovery folder.
    .PARAMETER DashboardData
        Array of PSCustomObject rows — one per host or VM.
    .PARAMETER OutputPath
        File path for the generated HTML.
    .PARAMETER ReportTitle
        Dashboard title shown in header and browser tab.
    .PARAMETER TemplatePath
        Path to VMware-Dashboard-Template.html. Defaults to same directory.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$DashboardData,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$ReportTitle = 'VMware vSphere Dashboard',
        [string]$TemplatePath
    )

    if (-not $TemplatePath) {
        $TemplatePath = Join-Path $PSScriptRoot 'VMware-Dashboard-Template.html'
        if (-not (Test-Path $TemplatePath)) {
            $TemplatePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'vmware\VMware-Dashboard-Template.html'
        }
    }
    if (-not (Test-Path $TemplatePath)) {
        Write-Error "Template not found: $TemplatePath"
        return
    }

    $titleMap = @{
        'Type'              = 'Type'
        'Name'              = 'Name'
        'PowerState'        = 'Power State'
        'IPAddress'         = 'IP Address'
        'Cluster'           = 'Cluster'
        'ESXiHost'          = 'ESXi Host'
        'GuestOS'           = 'Guest OS'
        'ToolsStatus'       = 'Tools Status'
        'CPU'               = 'CPU'
        'Memory'            = 'Memory'
        'CpuUsagePct'       = 'CPU %'
        'MemUsagePct'       = 'Mem %'
        'NetUsageKBps'      = 'Net KBps'
        'DiskUsageKBps'     = 'Disk KBps'
        'Hardware'          = 'Hardware'
        'VersionBuild'      = 'Version / Build'
        'Datastores'        = 'Datastores'
        'ProvisionedSpaceGB' = 'Provisioned GB'
        'UsedSpaceGB'       = 'Used GB'
        'NicCount'          = 'NICs'
        'DiskCount'         = 'Disks'
        'DiskLatencyMs'     = 'Disk Latency ms'
    }

    $firstObj = $DashboardData | Select-Object -First 1
    $columns = @()
    foreach ($prop in $firstObj.PSObject.Properties) {
        $title = if ($titleMap.ContainsKey($prop.Name)) { $titleMap[$prop.Name] } else { ($prop.Name -creplace '(?<=[a-z])([A-Z])', ' $1').Trim() }
        $col = @{
            field      = $prop.Name
            title      = $title
            sortable   = $true
            searchable = $true
        }
        if ($prop.Name -eq 'PowerState')  { $col.formatter = 'formatPowerState' }
        if ($prop.Name -eq 'ToolsStatus') { $col.formatter = 'formatToolsStatus' }
        if ($prop.Name -eq 'Type')        { $col.formatter = 'formatType' }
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
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQULVM/m3M12KidJ0bd2ej8zYPX
# gsmggh+aMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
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
# gjcCARUwIwYJKoZIhvcNAQkEMRYEFFuPgIW8KEStMvgd2nL4t10hgEj3MA0GCSqG
# SIb3DQEBAQUABIICAEOdrF/P90t4ndSvDdUV96NphgU7MHaoAf2X9Qp6tQJtuoIo
# yUgXSpFFG1qyIexPlqQBMVwMvKzqbhDumb1w79BY45Gdq2fp7Trlptr8tucR1Cr4
# x6RjQdX3I4pntIyKvFDUaty++wPpxWwEmbRBOBtUU5hz9YHyQBKbeJfT5hV1pb1A
# r8OU8pkW5wLAZSMhzOLfH5TZmEi0I8OBg4ECZN1YrVJDwuADVI0ZoihUMU2ZfRsD
# 7k5Bsl8LIxgIOfnqFvkq2oZvBki/mFWuUj6ElxhF75IJafIXxQFsJJPJ2hv7oa8h
# sj9x5T2clVJZcgNIcBdYn/ev8lXAJoTyTpXI7SNXtTRjAW1B2MkJyzunknwi1AM6
# L1GcfCLqs0lrjmXY/kWeX+Ll+XqO9vwPHKrJVmYBdr3TFLwmYNmGHkI6pfgK5I9g
# R90fY0txvGAhG0EWTVkWel8A7ZRHDMfAg11ApKPqadEkaFGK3UMPmoDDhnx6YqBC
# qPbbsylcCty9w3WlDP7UYfiYM8FXuhomercj1qIm+8IledwXO9LtL7b88ZOUJrtI
# fLpCeoGYbb0zOnnipTWDOLyB/Y316IiMEMwydKucqgxD8MMCw301KTbOD1THa1sm
# /PxUkRTaOSjlCjN+RTa6KAB7gQWGgV/Ft0XHaHYzqjddTjt/ZvGaI+Jp2SL4oYID
# JjCCAyIGCSqGSIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+
# RU7bww+P+ZIYNTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG
# 9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTEyMzIxMzMyN1owLwYJKoZIhvcNAQkE
# MSIEIDQq2olZp7CJ0OOkDkMuUQ8QsDGsXibNjjNbNLB59/nkMA0GCSqGSIb3DQEB
# AQUABIICAFo8S7wXOmCOxqWwoUVZZ0MP+8HGcrkdpuo7oV9+lw/nljKYOk697I42
# D35R+0CTCO2gx16KcOYU9wBQDX59AoE0HFekF5kq6/vKnYGo8vmpYNCQ//1OfGKu
# SFSTmYFzdDB4TpuRVamfZCvy1HxXANBA1EVC3vxd+gWmtA4OG+hBvpsRuWRKUYhy
# 4V+4lc8wwZ0PApqtFvlLym6UIR7vpxMdNf8/MuA2KgXBEOzzAPYqECa+q6Y4JRem
# XrSR7oXWNA8ZjpLcZAlehlGXChqUBNdPtVUhBZkPJeW6gGH8WFp1ENLh8mWxoh+o
# JuNOOxduor1FGfZ5CnYBOLm1KBrZPa0hM0D3m4GK2dqgyhlfGdeNeeSkg4mcjZwt
# iCgOm+IYHxTDXjt0Cb72pv+VxHeTQm7m/sVzB7ZBjJP9gl++pL2xRzSJhR8j+640
# UP2HjqenfdO5Jz/k4O+vaFy66IdEiY3MFzh2W0Uc81YkMhl8eeA1JOWmqckZ9I/w
# CUyd5lDNQYjHY3/kZGdSdRGJ7LCS6On1f4vkz24W8NelvXGdUZtOn073oXlEJ9x5
# B+B0z0onVylgTBcZkaQ1Ate8lhWNcygT6tFU8fztbdgYjLL5FC4RvN0VPESqf0tU
# fQ8elx3oAGjb4RYXEDDROXYWGTXLb68uPf28EE1nEpAFwIb8vRIw
# SIG # End signature block
