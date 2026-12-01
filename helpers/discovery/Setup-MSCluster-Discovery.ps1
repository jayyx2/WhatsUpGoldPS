#requires -Version 5.1
<#
.SYNOPSIS
    Discovers a Microsoft Windows Server Failover Cluster (WSFC/MSCS) and pushes a
    cluster-aware monitor plan to WhatsUp Gold.

.DESCRIPTION
    Point this at any single node of a failover cluster. It probes root\MSCluster over
    WMI and returns the whole cluster: nodes with their OS build and drain status,
    clustered roles with virtual network names, virtual IPs, failover policy, preferred
    owners and anti-affinity, cluster resources with their restart and health-check
    policy, cluster networks with roles and metrics, cluster shared volumes including
    redirected and maintenance state, cluster disk capacity, installed resource types,
    unassigned available disks, heartbeat tuning, and quorum and witness configuration
    with per-node vote weights. SQL Failover Cluster Instances and Always On AG
    listeners are identified along the way.

    Anything unhealthy is called out as it is found: nodes not Up or being drained,
    mismatched node builds, roles not Online, resources not Online, CSVs in redirected
    or maintenance mode, a single or absent cluster-communication network, cluster disks
    below 10% free, and an even vote count with no witness configured.

    It then builds a monitor plan that respects how a cluster actually behaves:

      NODE devices (addressed by the node IP) get the node-local resources:
        - Cluster Service (ClusSvc) active monitor
        - Every cluster performance counter validated to return data on that node
          (cluster database, cluster API, network reconnections, resource control
          manager, CSV file system, Storage Spaces Direct, and so on)

      ROLE devices (addressed by the role's virtual IP) get the shared resource:
        - Role availability. A clustered role floats between nodes, so its virtual IP
          is the only honest place to answer "is this role up".

    That split is the point of the script. Putting shared-resource monitors on the
    physical nodes is what produces false alarms on whichever node does not currently
    own the role.

    Counter discovery is validated, not assumed: each candidate class is queried and
    only properties that return a numeric value are turned into monitors. Classes
    differ per node depending on installed roles (S2D, CSV, SQL), so every node is
    probed independently.

    Prerequisites:
      1. WMI/DCOM access to at least one cluster node
      2. Credentials with local administrator rights on the nodes
      3. WhatsUpGoldPS module (only for -Action PushToWUG / DashboardAndPush)

.PARAMETER Target
    One or more cluster node names or IP addresses. Any single reachable node returns
    the entire cluster topology; extra targets only add resilience.

.PARAMETER Credential
    PSCredential for WMI access. When omitted, resolved from the DPAPI discovery vault.

.PARAMETER CounterClass
    Wildcard filter applied to the discovered cluster performance counter classes.
    Example: '*ClusterCSV*','*ClusterDatabase*'. Used with -IncludeClusterPerformanceCounters.

.PARAMETER MaxPerfMonitorsPerNode
    Cap on performance monitors assigned to each node device. A cluster running S2D can
    expose hundreds of counters; this keeps the push sane. Default: 60. Use 0 for no cap.

.PARAMETER SkipRoleDevices
    Do not create or monitor the clustered role virtual IP devices. Node monitoring only.

.PARAMETER IncludeClusterCore
    Also create a device for the cluster core network name and its virtual IP. By default,
    the cluster core is inventory-only; clustered application roles get their own devices.

.PARAMETER SkipNodePerfMonitors
    Discover and report cluster counters but do not push them. Leaves the Cluster
    Service monitor on the nodes and role availability on the virtual IPs.

.PARAMETER IncludeClusterPerformanceCounters
    Include validated cluster performance counters. By default, MSCluster creates only
    service monitors and clustered-role availability. Use this switch for extra cluster
    counter monitoring; combine it with -CounterClass to select specific classes.

.PARAMETER PrimaryRole
    Primary device role applied to every cluster device before the rescan.
    Default: 'Windows Server'.

.PARAMETER SubRole
    Sub-roles applied to every cluster device before the rescan. The 'Windows'
    sub-role is what supplies the built-in CPU, Disk and Memory utilization
    monitors, so the rescan adds them automatically.
    Default: 'Windows', 'Windows Server'.

.PARAMETER SkipRescan
    Do not queue the post-push rescan. Roles are still applied.

    By default a device is only rescanned when it has no performance monitors
    yet, so reruns against an already-scanned cluster cost one read per device
    and go straight to adding any missing cluster monitors.

.PARAMETER RescanTimeoutMinutes
    How long to wait for the queued rescan to finish before setting display
    names. Default: 20. Ignored when nothing needed a rescan.

    Rescans are issued once for the dedicated MSCluster-WhatsUpGoldPS group;
    when any device needs a rescan, all devices in that group are refreshed.

.PARAMETER DeviceGroupName
    WUG device group that newly created cluster devices are placed into.

.PARAMETER PollingIntervalMinutes
    Polling interval for performance monitor assignments. Omit to use the WUG default.

.PARAMETER PollingIntervalSeconds
    Polling interval for active monitor assignments. Omit to use the WUG default.

.PARAMETER Action
    Skips the interactive menu.
    Valid values: PushToWUG, ExportJSON, ExportCSV, ShowTable, Dashboard, DashboardAndPush, None.

.PARAMETER WUGServer
    WhatsUp Gold server address. Only needed for PushToWUG.

.PARAMETER WUGCredential
    PSCredential for WhatsUp Gold. When omitted, Connect-WUGServer -AutoConnect is used.

.PARAMETER WUGWindowsUser
    Windows username for a newly created WUG credential. Defaults to the WMI
    credential username. Existing WUG credentials are reused without changes.

.PARAMETER OutputPath
    Directory for exports and dashboards.
    Default: %LOCALAPPDATA%\WhatsUpGoldPS\DiscoveryHelpers\Output.

.PARAMETER SkipDashboardDeployment
    Do not copy the generated dashboard to a local WUG installation.

.PARAMETER PlanOutputPath
    Optional secret-redacted CLIXML monitor plan for the discovery runner.

.PARAMETER NonInteractive
    Suppress prompts. Uses cached vault credentials.

.EXAMPLE
    .\Setup-MSCluster-Discovery.ps1 -Target 'SQLNODE1' -Action ShowTable

    Discover the cluster that SQLNODE1 belongs to and print the full plan.

.EXAMPLE
    .\Setup-MSCluster-Discovery.ps1 -Target 'SQLNODE1' -Action Dashboard

    Generate the cluster inventory dashboard without touching WhatsUp Gold.

.EXAMPLE
    .\Setup-MSCluster-Discovery.ps1 -Target 'SQLNODE1' -Action PushToWUG -DeviceGroupName 'Clusters'

    Create node devices and role virtual IP devices in the 'Clusters' group, then attach
    node-local counters to the nodes and role availability to the virtual IPs.

.EXAMPLE
    .\Setup-MSCluster-Discovery.ps1 -Target 'HVNODE1' -CounterClass '*ClusterCSV*','*ClusterDatabase*' -Action PushToWUG

    Push only the CSV and cluster database counters.

.EXAMPLE
    .\Setup-MSCluster-Discovery.ps1 -Target 'SQLNODE1' -SkipNodePerfMonitors -Action PushToWUG

    Availability only: Cluster Service on the nodes, role health on the virtual IPs.

.EXAMPLE
    .\Setup-MSCluster-Discovery.ps1 -Target 'SQLNODE1' -Action DashboardAndPush -NonInteractive

    Unattended run suitable for a scheduled task.

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Requires: WhatsUpGoldPS module (for PushToWUG), PowerShell 5.1+
    Encoding: UTF-8 with BOM
#>
[CmdletBinding()]
param(
    [string[]]$Target,

    [PSCredential]$Credential,

    [string[]]$CounterClass,

    [ValidateRange(0, 5000)]
    [int]$MaxPerfMonitorsPerNode = 60,

    [switch]$SkipRoleDevices,

    [switch]$IncludeClusterCore,

    [switch]$SkipNodePerfMonitors,

    [Alias('IncludeNodePerfMonitors')]
    [switch]$IncludeClusterPerformanceCounters,

    [string]$PrimaryRole = 'Windows Server',

    [string[]]$SubRole = @('Windows', 'Windows Server'),

    [switch]$SkipRescan,

    [ValidateRange(1, 240)]
    [int]$RescanTimeoutMinutes = 20,

    [string]$DeviceGroupName,

    [ValidateRange(1, 1440)]
    [int]$PollingIntervalMinutes,

    [ValidateRange(60, 86400)]
    [int]$PollingIntervalSeconds,

    [ValidateSet('PushToWUG', 'ExportJSON', 'ExportCSV', 'ShowTable', 'Dashboard', 'DashboardAndPush', 'None')]
    [string]$Action,

    [string]$WUGServer,

    [PSCredential]$WUGCredential,

    [string]$WUGWindowsUser,

    [string]$OutputPath,

    [string]$PlanOutputPath,

    [switch]$SkipDashboardDeployment,

    [switch]$NonInteractive
)

# ==============================================================================
# Load the discovery framework and this provider
# ==============================================================================
$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent

$discoveryHelpersPath = Join-Path $scriptDir 'DiscoveryHelpers.ps1'
if (-not (Test-Path $discoveryHelpersPath)) {
    Write-Error "DiscoveryHelpers.ps1 not found at '$discoveryHelpersPath'. Cannot continue."
    return
}
. $discoveryHelpersPath

$providerPath = Join-Path $scriptDir 'DiscoveryProvider-MSCluster.ps1'
if (-not (Test-Path $providerPath)) {
    Write-Error "DiscoveryProvider-MSCluster.ps1 not found at '$providerPath'. Cannot continue."
    return
}
. $providerPath

$dynDashPath = Join-Path (Split-Path $scriptDir -Parent) 'reports\Export-DynamicDashboardHtml.ps1'
if (Test-Path $dynDashPath) { . $dynDashPath }

Write-Host ""
Write-Host "=== Microsoft Failover Cluster Discovery ===" -ForegroundColor Cyan
Write-Host ""

# ==============================================================================
# STEP 1: Targets
# ==============================================================================
if ($Target) {
    $clusterTargets = @($Target)
}
elseif ($NonInteractive) {
    Write-Error 'No -Target supplied and running non-interactively. Exiting.'
    return
}
else {
    Write-Host "Enter any cluster node - IP address, hostname, or FQDN." -ForegroundColor Cyan
    Write-Host "One node is enough; the whole cluster is discovered from it." -ForegroundColor Gray
    $hostInput = Read-Host -Prompt "Cluster node(s)"
    $clusterTargets = @($hostInput -split '\s*,\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

if ($clusterTargets.Count -eq 0) {
    Write-Error 'No valid cluster node provided. Exiting.'
    return
}
Write-Host "Targets: $($clusterTargets -join ', ')" -ForegroundColor Cyan
Write-Host ""

# ==============================================================================
# STEP 2: Credentials (DPAPI vault)
# ==============================================================================
if ($Credential) {
    $wmiCred = $Credential
}
else {
    $vaultName = 'Windows.WMI.Credential.1'
    $credSplat = @{ Name = $vaultName; CredType = 'PSCredential'; ProviderLabel = 'Failover Cluster (WMI)' }
    if ($NonInteractive) { $credSplat.NonInteractive = $true }
    elseif ($Action)     { $credSplat.AutoUse = $true }
    $wmiCred = Resolve-DiscoveryCredential @credSplat
}

if (-not $wmiCred) {
    Write-Error 'No credentials available. Provide -Credential or configure the vault. Exiting.'
    return
}
if (-not $WUGWindowsUser) { $WUGWindowsUser = $wmiCred.UserName }

# ==============================================================================
# STEP 3: Discover
# ==============================================================================
Write-Host "Discovering cluster from: $($clusterTargets -join ', ')..." -ForegroundColor Cyan

$credHash = @{
    Username     = $wmiCred.UserName
    Password     = $wmiCred.GetNetworkCredential().Password
    PSCredential = $wmiCred
}

# One node returns the whole cluster, so a target is only scanned when it belongs
# to a cluster not already discovered. Extra targets therefore act as fallbacks
# for an unreachable node, while nodes of a genuinely different cluster still get
# discovered in the same run.
$plan = @()
$seenClusters = @{}
$coveredTargets = @{}
$incompleteInventory = @{}
$pending = [System.Collections.Generic.List[string]]::new()
foreach ($t in $clusterTargets) { $pending.Add($t) }

while ($pending.Count -gt 0) {
    $currentTarget = $pending[0]
    $pending.RemoveAt(0)

    $discoveryOptions = @{
        SkipNodePerfMonitors = [bool]($SkipNodePerfMonitors -or -not $IncludeClusterPerformanceCounters)
        CounterClass         = $CounterClass
    }
    $result = @(Invoke-Discovery -ProviderName 'MSCluster' -Target @($currentTarget) -Credential $credHash -Options $discoveryOptions)
    if ($discoveryOptions.RequiredInventoryError) {
        $incompleteInventory[$currentTarget] = $discoveryOptions.RequiredInventoryError
        if ($Action -in @('PushToWUG', 'DashboardAndPush')) {
            Write-Warning "Incomplete cluster inventory from '$currentTarget'; trying another target."
            continue
        }
    }
    if ($result.Count -eq 0) { continue }

    $coveredTargets[$currentTarget] = $true
    foreach ($it in $result) {
        foreach ($member in @($it.Attributes['MSCluster.NodeName'], $it.Attributes['MSCluster.NodeIP'])) {
            if ($member) { $coveredTargets[$member] = $true }
        }
    }
    foreach ($member in @($result[0].Attributes['MSCluster.Nodes'] -split ',')) {
        if ($member.Trim()) { $coveredTargets[$member.Trim()] = $true }
    }

    $foundCluster = $result[0].Attributes['MSCluster.ClusterName']
    if ($foundCluster -and $seenClusters.ContainsKey($foundCluster)) {
        Write-Host "  $currentTarget belongs to '$foundCluster', already discovered. Skipping." -ForegroundColor DarkGray
        continue
    }
    if ($foundCluster) { $seenClusters[$foundCluster] = $true }
    $plan += $result

    # Remaining targets that are members of this cluster no longer need scanning
    $members = @{}
    foreach ($it in $result) {
        $mn = $it.Attributes['MSCluster.NodeName']
        $mi = $it.Attributes['MSCluster.NodeIP']
        if ($mn) { $members[$mn] = $true }
        if ($mi) { $members[$mi] = $true }
    }
    foreach ($nn in @($result[0].Attributes['MSCluster.Nodes'] -split ',')) {
        if ($nn) { $members[$nn.Trim()] = $true }
    }

    for ($p = $pending.Count - 1; $p -ge 0; $p--) {
        $cand = $pending[$p]
        $short = if ($cand -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -and $cand -match '^([^.]+)\.') { $Matches[1] } else { $cand }
        if ($members.ContainsKey($cand) -or $members.ContainsKey($short)) {
            Write-Host "  $cand is a node of '$foundCluster'. Already covered." -ForegroundColor DarkGray
            $pending.RemoveAt($p)
        }
    }
}

if ($plan.Count -eq 0) {
    if ($Action -in @('PushToWUG', 'DashboardAndPush')) {
        throw 'No MSCluster plan was discovered; no WUG push was started.'
    }
    Write-Warning "Nothing discovered. Check connectivity, credentials, and that the target is a cluster node."
    return
}

if ($seenClusters.Count -gt 1) {
    Write-Host "  Discovered $($seenClusters.Count) clusters: $(@($seenClusters.Keys) -join ', ')" -ForegroundColor Cyan
}

# Safety net in case two seeds resolved to the same cluster under different names
$uniquePlan = [ordered]@{}
foreach ($it in $plan) {
    if (-not $uniquePlan.Contains($it.UniqueKey)) { $uniquePlan[$it.UniqueKey] = $it }
}
$plan = @($uniquePlan.Values)

# ==============================================================================
# STEP 4: Apply counter filters, then group the plan into devices
# ==============================================================================
if ($SkipNodePerfMonitors -or -not $IncludeClusterPerformanceCounters) {
    $plan = @($plan | Where-Object { $_.ItemType -ne 'PerformanceMonitor' })
}
elseif ($CounterClass) {
    $plan = @($plan | Where-Object {
        if ($_.ItemType -ne 'PerformanceMonitor') { return $true }
        $cls = $_.MonitorParams['WmiFormattedRelativePath']
        foreach ($pat in $CounterClass) {
            if ($cls -like $pat) { return $true }
        }
        return $false
    })
}

if ($SkipRoleDevices) {
    $plan = @($plan | Where-Object { $_.Attributes['MSCluster.DeviceType'] -ne 'Role' })
}
elseif (-not $IncludeClusterCore) {
    $plan = @($plan | Where-Object {
        $_.Attributes['MSCluster.DeviceType'] -ne 'Role' -or
        $_.Attributes['MSCluster.RoleKind'] -ne 'ClusterCore'
    })
}

$devicePlan = [ordered]@{}

foreach ($item in $plan) {
    $devType = $item.Attributes['MSCluster.DeviceType']
    $itemCluster = $item.Attributes['MSCluster.ClusterName']

    switch ($devType) {
        'Node' {
            $name = $item.Attributes['MSCluster.NodeName']
            $key  = "$itemCluster|node:$name"
            $ip   = $item.Attributes['MSCluster.NodeIP']
            $kind = 'Node'
        }
        'Role' {
            $name = $item.Attributes['MSCluster.VirtualName']
            # Group names such as 'Cluster Group' repeat in every cluster, so the
            # key has to be cluster-qualified.
            $key  = "$itemCluster|role:$($item.Attributes['MSCluster.ResourceGroup'])"
            $ip   = $item.Attributes['MSCluster.PrimaryIP']
            $kind = $item.Attributes['MSCluster.RoleKind']
        }
        default { continue }
    }

    if (-not $devicePlan.Contains($key)) {
        $devicePlan[$key] = @{
            Name    = $name
            IP      = $ip
            IPs     = @($item.Attributes['MSCluster.VirtualIP'] -split ',' | Where-Object { $_ })
            Type    = $devType
            Kind    = $kind
            Cluster = $itemCluster
            Attrs   = $item.Attributes
            Items   = [System.Collections.ArrayList]@()
        }
    }
    [void]$devicePlan[$key].Items.Add($item)
}

$clusterName = @($seenClusters.Keys) -join ', '

# Cap per-node performance monitors so a big S2D cluster does not flood WUG
$cappedCount = 0
if ($MaxPerfMonitorsPerNode -gt 0) {
    foreach ($key in @($devicePlan.Keys)) {
        $dev = $devicePlan[$key]
        if ($dev.Type -ne 'Node') { continue }

        $perfItems = @($dev.Items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' })
        if ($perfItems.Count -le $MaxPerfMonitorsPerNode) { continue }

        $keepPerf   = @($perfItems | Select-Object -First $MaxPerfMonitorsPerNode)
        $activeItems = @($dev.Items | Where-Object { $_.ItemType -ne 'PerformanceMonitor' })
        $cappedCount += ($perfItems.Count - $keepPerf.Count)

        $newItems = [System.Collections.ArrayList]@()
        foreach ($i in $activeItems) { [void]$newItems.Add($i) }
        foreach ($i in $keepPerf)    { [void]$newItems.Add($i) }
        $dev.Items = $newItems
    }

    if ($cappedCount -gt 0) {
        # Rebuild the plan so exports and the push agree with the capped device plan
        $rebuilt = [System.Collections.ArrayList]@()
        foreach ($key in $devicePlan.Keys) {
            foreach ($i in $devicePlan[$key].Items) { [void]$rebuilt.Add($i) }
        }
        $plan = @($rebuilt)
    }
}

$nodeDevices = @($devicePlan.Values | Where-Object { $_.Type -eq 'Node' })
if ($PlanOutputPath) { Export-DiscoveryRunnerPlan -Plan $plan -Path $PlanOutputPath }
$roleDevices = @($devicePlan.Values | Where-Object { $_.Type -eq 'Role' })
$nodesNoIP   = @($nodeDevices | Where-Object { -not $_.IP })

function Get-MSClusterWUGCredential {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][string]$UserName,
        [Parameter(Mandatory = $true)][PSCredential]$Credential
    )

    $matches = @(Get-WUGCredential -SearchValue $Name -Type windows -ErrorAction Stop |
        Where-Object { $_.name -eq $Name })
    if ($matches.Count -gt 1) { throw "More than one WUG credential is named '$Name'." }
    if ($matches.Count -eq 1) {
        $credentialResult = $matches[0]
    }
    else {
        $credentialResult = Add-WUGCredential -Name $Name -Description "Windows WMI credential for $Name" `
            -Type windows -WindowsUser $UserName -WindowsPassword $Credential.GetNetworkCredential().Password `
            -Confirm:$false -ErrorAction Stop
    }
    $id = if ($credentialResult.id) { $credentialResult.id } else { $credentialResult.resourceId }
    if (-not $id) {
        $matches = @(Get-WUGCredential -SearchValue $Name -Type windows -ErrorAction Stop |
            Where-Object { $_.name -eq $Name })
        if ($matches.Count -ne 1) { throw "Could not uniquely resolve Windows credential '$Name'." }
        $id = if ($matches[0].id) { $matches[0].id } else { $matches[0].resourceId }
    }
    if (-not $id) { throw "WUG returned no ID for Windows credential '$Name'." }
    return [PSCustomObject]@{ Name = $Name; Id = $id }
}

function Find-MSClusterWUGDevice {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string]$Address)

    $matches = @{}
    foreach ($term in @($Address, $Name) | Select-Object -Unique) {
        foreach ($device in @(Get-WUGDevice -SearchValue $term -ErrorAction Stop)) {
            if ($device.address -eq $Address -or $device.networkAddress -eq $Address -or
                $device.hostName -eq $Name -or $device.displayName -eq $Name) {
                if (-not $device.id) { throw "WUG returned a matching device without an ID for '$Name'." }
                $matches[[string]$device.id] = $device
            }
        }
    }
    if ($matches.Count -gt 1) { throw "Multiple WUG devices match '$Name' or '$Address'; refusing to choose one." }
    if ($matches.Count -eq 1) { return @($matches.Values)[0] }
}

function Assert-MSClusterMonitorAssignments {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object[]]$Plan,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][hashtable]$ActiveLibrary,
        [Parameter(Mandatory = $true)][AllowEmptyCollection()][hashtable]$PerformanceLibrary
    )

    foreach ($deviceId in @($Plan | ForEach-Object { [int]$_.DeviceId } | Select-Object -Unique)) {
        foreach ($type in @('active', 'performance')) {
            $itemType = if ($type -eq 'active') { 'ActiveMonitor' } else { 'PerformanceMonitor' }
            $library = if ($type -eq 'active') { $ActiveLibrary } else { $PerformanceLibrary }
            $expected = @($Plan | Where-Object { $_.DeviceId -eq $deviceId -and $_.ItemType -eq $itemType } |
                ForEach-Object { [string]$library[$_.Name] } | Select-Object -Unique)
            if (-not $expected.Count) { continue }
            $assigned = @{}
            $seenPages = @{}
            $pageId = $null
            do {
                $uri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/monitors/-?type=$type&view=basic&limit=250"
                if ($pageId) { $uri += "&pageId=$([uri]::EscapeDataString($pageId))" }
                $response = Get-WUGAPIResponse -Uri $uri -Method GET -ErrorAction Stop
                if (-not $response -or -not $response.PSObject.Properties['data']) {
                    throw "WUG returned an invalid $type assignment response for device $deviceId."
                }
                foreach ($entry in @($response.data)) {
                    if ($entry.monitorTypeId) { $assigned[[string]$entry.monitorTypeId] = $true }
                }
                $pageId = if ($response.paging) { [string]$response.paging.nextPageId } else { $null }
                if ($pageId) {
                    if ($seenPages.ContainsKey($pageId)) { throw "WUG repeated assignment page '$pageId'." }
                    $seenPages[$pageId] = $true
                }
            } while ($pageId)
            $missing = @($expected | Where-Object { -not $assigned.ContainsKey($_) })
            if ($missing.Count) { throw "Device $deviceId is missing $type monitor ID(s): $($missing -join ', ')." }
        }
    }
}

function Sync-MSClusterPrimaryInterface {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][int]$DeviceId,
        [Parameter(Mandatory = $true)][string]$DeviceName,
        [Parameter(Mandatory = $true)][string]$Address
    )

    $interfaces = @(Get-WUGDeviceInterface -DeviceId $DeviceId -ErrorAction Stop)
    $defaults = @($interfaces | Where-Object { $_.defaultInterface -eq $true })
    if ($defaults.Count -ne 1 -or -not $defaults[0].interfaceId) {
        throw "Cannot resolve the default interface for '$DeviceName' (device $DeviceId)."
    }

    if ($defaults[0].address -eq $Address) { return }
    $matching = @($interfaces | Where-Object { $_.address -eq $Address })
    if ($matching.Count -gt 1) { throw "Multiple interfaces on '$DeviceName' have address '$Address'." }
    if ($matching.Count -eq 1) {
        if (-not $matching[0].interfaceId) { throw "The interface for '$Address' on '$DeviceName' has no ID." }
        Set-WUGDeviceInterface -DeviceId $DeviceId -InterfaceId $matching[0].interfaceId `
            -IsDefault $true -Confirm:$false -ErrorAction Stop | Out-Null
    }
    else {
        Set-WUGDeviceInterface -DeviceId $DeviceId -InterfaceId $defaults[0].interfaceId `
            -NetworkAddress $Address -IsDefault $true -Confirm:$false -ErrorAction Stop | Out-Null
    }

    $updated = @(Get-WUGDeviceInterface -DeviceId $DeviceId -Default -ErrorAction Stop)
    if ($updated.Count -ne 1 -or $updated[0].address -ne $Address) {
        throw "WUG did not confirm '$Address' as the default interface for '$DeviceName'."
    }
}

function Sync-MSClusterDeviceInterfaces {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][int]$DeviceId,
        [Parameter(Mandatory = $true)][string]$DeviceName,
        [Parameter(Mandatory = $true)][string[]]$Addresses
    )

    $desired = @($Addresses | Where-Object {
        $_ -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$'
    } | Select-Object -Unique)
    if ($desired.Count -eq 0) { return }
    $pollByName = $desired.Count -gt 1

    $existingAddresses = @{}
    $existingInterfaces = @{}
    foreach ($iface in @(Get-WUGDeviceInterface -DeviceId $DeviceId -ErrorAction Stop)) {
        $address = if ($iface.address) { [string]$iface.address } else { [string]$iface.networkAddress }
        if ($address) {
            $existingAddresses[$address] = $true
            $existingInterfaces[$address] = $iface
        }
    }

    foreach ($address in $desired) {
        if ($existingAddresses.ContainsKey($address)) {
            if ($pollByName -and ($existingInterfaces[$address].pollUsingName -ne $true -or
                $existingInterfaces[$address].hostName -ne $DeviceName)) {
                $interfaceId = if ($existingInterfaces[$address].interfaceId) {
                    [string]$existingInterfaces[$address].interfaceId
                }
                else { [string]$existingInterfaces[$address].id }
                if (-not $interfaceId) { throw "The interface for '$address' on '$DeviceName' has no ID." }
                Set-WUGDeviceInterface -DeviceId $DeviceId -InterfaceId $interfaceId `
                    -NetworkName $DeviceName -PollUsingName $true -Confirm:$false -ErrorAction Stop | Out-Null
                Write-Host "           Set interface $address to poll by hostname ($DeviceName)" -ForegroundColor Green
            }
            continue
        }
        Add-WUGDeviceInterface -DeviceId $DeviceId -Address $address -HostName $DeviceName `
            -PollUsingName $pollByName -Confirm:$false -ErrorAction Stop | Out-Null
        Write-Host "           Added interface $address$(if ($pollByName) { ' (poll by hostname)' })" -ForegroundColor Green
    }

    $verified = @(Get-WUGDeviceInterface -DeviceId $DeviceId -ErrorAction Stop)
    foreach ($address in $desired) {
        $matches = @($verified | Where-Object { $_.address -eq $address })
        if ($matches.Count -ne 1 -or ($pollByName -and
            ($matches[0].pollUsingName -ne $true -or $matches[0].hostName -ne $DeviceName))) {
            throw "WUG did not confirm the expected interface '$address' for '$DeviceName'."
        }
    }
}

function Sync-MSClusterDevicePolling {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][int]$DeviceId,
        [Parameter(Mandatory = $true)][string]$DeviceName,
        [Parameter(Mandatory = $true)][bool]$PollByHostName
    )

    try {
        Set-WUGDevicePollingConfig -DeviceId $DeviceId -PollByHostName $PollByHostName | Out-Null
        Write-Host "           Device polling: $(if ($PollByHostName) { 'hostname' } else { 'address' })" -ForegroundColor Green
    }
    catch {
        Write-Warning "  Failed to set device polling for '$DeviceName': $_"
    }
}

function Wait-MSClusterDeviceScans {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string[]]$ScanId,
        [Parameter(Mandatory = $true)][int]$TimeoutMinutes
    )

    $deadline = (Get-Date).AddMinutes($TimeoutMinutes)
    do {
        $pageId = $null
        $seenPages = @{}
        $activeIds = @()
        do {
            $uri = "$($global:WhatsUpServerBaseURI)/api/v1/device-scan/-/status?activeOnly=true&limit=250"
            if ($pageId) { $uri += "&pageId=$([uri]::EscapeDataString($pageId))" }
            $response = Get-WUGAPIResponse -Uri $uri -Method GET -ErrorAction Stop
            if (-not $response -or -not $response.PSObject.Properties['data']) {
                throw 'WUG returned an invalid scan status response.'
            }
            $activeIds += @($response.data | Where-Object { $_ -and $_.id } | ForEach-Object { [string]$_.id })
            $pageId = [string]$response.paging.nextPageId
            if ($pageId) {
                if ($seenPages.ContainsKey($pageId)) { throw "WUG repeated scan status page '$pageId'." }
                $seenPages[$pageId] = $true
            }
        } while ($pageId)

        $remaining = @($ScanId | Where-Object { $activeIds -contains $_ })
        if ($remaining.Count -eq 0) { return }
        if ((Get-Date) -ge $deadline) { break }
        Start-Sleep -Seconds 20
    } while ((Get-Date) -lt $deadline)

    throw "MSCluster scan(s) $($remaining -join ', ') did not finish within $TimeoutMinutes minutes."
}

# ==============================================================================
# STEP 5: Show what was found
# ==============================================================================
Write-Host ""
Write-Host "Discovery complete!" -ForegroundColor Green
Write-Host "  Cluster:                 $clusterName" -ForegroundColor White
Write-Host "  Nodes:                   $($nodeDevices.Count)" -ForegroundColor White
Write-Host "  Roles with a virtual IP: $($roleDevices.Count)" -ForegroundColor White
Write-Host "  Total plan items:        $($plan.Count)" -ForegroundColor White
Write-Host "    Active monitors:       $(@($plan | Where-Object { $_.ItemType -eq 'ActiveMonitor' }).Count)" -ForegroundColor White
Write-Host "    Performance monitors:  $(@($plan | Where-Object { $_.ItemType -eq 'PerformanceMonitor' }).Count)" -ForegroundColor White
if ($cappedCount -gt 0) {
    Write-Host "  Counters trimmed by -MaxPerfMonitorsPerNode: $cappedCount" -ForegroundColor Yellow
}
Write-Host ""

if ($nodesNoIP.Count -gt 0) {
    Write-Host "Nodes without a resolvable IPv4 address (cannot be created in WUG):" -ForegroundColor Yellow
    foreach ($n in $nodesNoIP) { Write-Host "    $($n.Name)" -ForegroundColor DarkYellow }
    Write-Host ""
}

$sampleNodeAttrs = $null
if ($nodeDevices.Count -gt 0) { $sampleNodeAttrs = $nodeDevices[0].Attrs }
if ($sampleNodeAttrs) {
    foreach ($cn in @($seenClusters.Keys)) {
        $cNode = @($nodeDevices | Where-Object { $_.Cluster -eq $cn }) | Select-Object -First 1
        if (-not $cNode) { continue }
        $ca = $cNode.Attrs
        Write-Host "Quorum - $cn" -ForegroundColor Cyan
        Write-Host "    Type:          $($ca['MSCluster.QuorumType'])" -ForegroundColor Gray
        Write-Host "    Witness:       $(if ($ca['MSCluster.WitnessType']) { "$($ca['MSCluster.WitnessType']) ($($ca['MSCluster.WitnessState']))" } else { 'none configured' })" -ForegroundColor Gray
        Write-Host "    Total votes:   $($ca['MSCluster.QuorumVotes'])" -ForegroundColor Gray
        if ($ca['MSCluster.ClusterDisks']) {
            Write-Host "    Cluster disks: $($ca['MSCluster.ClusterDisks'])" -ForegroundColor Gray
        }
        Write-Host ""
    }
}

$badRoles = @($roleDevices | Where-Object { $_.Attrs['MSCluster.UnhealthyResources'] -or ($_.Attrs['MSCluster.RoleState'] -and $_.Attrs['MSCluster.RoleState'] -ne 'Online') })
$badNodes = @($nodeDevices | Where-Object { $_.Attrs['MSCluster.NodeState'] -ne 'Up' })
if ($badNodes.Count -gt 0 -or $badRoles.Count -gt 0) {
    Write-Host "Needs attention:" -ForegroundColor Yellow
    foreach ($n in $badNodes) {
        Write-Host "    Node $($n.Name): $($n.Attrs['MSCluster.NodeState'])" -ForegroundColor DarkYellow
    }
    foreach ($r in $badRoles) {
        $detail = $r.Attrs['MSCluster.UnhealthyResources']
        if (-not $detail) { $detail = $r.Attrs['MSCluster.RoleState'] }
        Write-Host "    Role $($r.Name): $detail" -ForegroundColor DarkYellow
    }
    Write-Host ""
}

# Every clustered role, including those with no virtual IP. A role only becomes its
# own WUG device when it owns one; the rest live on whichever node currently owns them.
$roleRows = @()
foreach ($cn in @($seenClusters.Keys)) {
    $srcNode = @($nodeDevices | Where-Object { $_.Cluster -eq $cn }) | Select-Object -First 1
    if (-not $srcNode) { continue }
    $raw = $srcNode.Attrs['MSCluster.AllRoles']
    if (-not $raw) { continue }
    foreach ($entry in @($raw -split ';')) {
        if (-not $entry) { continue }
        $f = $entry -split '\|'
        if ($f.Count -lt 5) { continue }
        $roleRows += [PSCustomObject]@{
            Cluster   = $cn
            Role      = $f[0]
            Kind      = $f[1]
            State     = $f[2]
            OwnerNode = $f[3]
            VirtualIP = $f[4]
            Monitored = if ($f[4] -eq 'no-VIP') { 'on owner node' } else { 'own device' }
        }
    }
}

if ($roleRows.Count -gt 0) {
    Write-Host "Clustered roles:" -ForegroundColor Cyan
    $roleRows | Format-Table Cluster, Role, Kind, State, OwnerNode, VirtualIP, Monitored -AutoSize
    $noVip = @($roleRows | Where-Object { $_.VirtualIP -eq 'no-VIP' })
    if ($noVip.Count -gt 0) {
        Write-Host "  $($noVip.Count) role(s) have no virtual IP (VM and storage roles typically do not) so they get no device of their own." -ForegroundColor Gray
        Write-Host ""
    }
}

Write-Host "Cluster device layout:" -ForegroundColor Cyan
$devicePlan.Values | Sort-Object @{E = { $_.Type }}, @{E = { $_.Name }} |
    ForEach-Object {
        [PSCustomObject]@{
            Cluster  = $_.Cluster
            Device   = $_.Name
            Type     = $_.Type
            Kind     = $_.Kind
            IP       = if ($_.IP) { $_.IP } else { '(none)' }
            Scope    = if ($_.Type -eq 'Role') { 'Shared' } else { 'Node-local' }
            Monitors = $_.Items.Count
        }
    } | Format-Table -AutoSize

# Flattened rows for dashboards and exports
$inventory = @()
foreach ($key in $devicePlan.Keys) {
    $dev = $devicePlan[$key]
    $a   = $dev.Attrs
    $inventory += [PSCustomObject]@{
        Cluster       = $dev.Cluster
        Device        = $dev.Name
        Type          = $dev.Type
        Kind          = $dev.Kind
        IP            = $dev.IP
        Scope         = if ($dev.Type -eq 'Role') { 'Shared' } else { 'Node-local' }
        State         = if ($dev.Type -eq 'Node') { $a['MSCluster.NodeState'] } else { $a['MSCluster.RoleState'] }
        OwnerNode     = $a['MSCluster.OwnerNode']
        ResourceGroup = $a['MSCluster.ResourceGroup']
        SqlInstance   = $a['MSCluster.SqlInstance']
        AvailGroup    = $a['MSCluster.AvailabilityGroup']
        Resources     = $a['MSCluster.Resources']
        ResourceTypes = $a['MSCluster.ResourceTypesInUse']
        ResourcePolicy = $a['MSCluster.ResourcePolicy']
        Unhealthy     = $a['MSCluster.UnhealthyResources']
        FailoverPolicy = $a['MSCluster.FailoverPolicy']
        PreferredOwner = $a['MSCluster.PreferredOwners']
        AntiAffinity  = $a['MSCluster.AntiAffinity']
        NodeBuild     = $a['MSCluster.NodeBuild']
        DrainStatus   = $a['MSCluster.NodeDrainStatus']
        NodeVote      = $a['MSCluster.NodeVote']
        QuorumVotes   = $a['MSCluster.QuorumVotes']
        QuorumType    = $a['MSCluster.QuorumType']
        DynamicQuorum = $a['MSCluster.DynamicQuorum']
        Witness       = $a['MSCluster.WitnessType']
        WitnessState  = $a['MSCluster.WitnessState']
        S2DEnabled    = $a['MSCluster.S2DEnabled']
        SharedVolumes = $a['MSCluster.SharedVolumes']
        ClusterDisks  = $a['MSCluster.ClusterDisks']
        AvailableDisks = $a['MSCluster.AvailableDisks']
        Networks      = $a['MSCluster.Networks']
        Heartbeat     = $a['MSCluster.HeartbeatTuning']
        ActiveCount   = @($dev.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' }).Count
        PerfCount     = @($dev.Items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' }).Count
    }
}

# ==============================================================================
# STEP 6: Action
# ==============================================================================
if ($OutputPath) { $OutputDir = $OutputPath }
else { $OutputDir = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output' }
if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }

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
    Write-Host ""
    Write-Host "What would you like to do?" -ForegroundColor Cyan
    Write-Host "  [1] Push to WhatsUp Gold (creates node + role devices, attaches monitors)"
    Write-Host "  [2] Export plan to JSON file"
    Write-Host "  [3] Export inventory to CSV file"
    Write-Host "  [4] Show full plan table"
    Write-Host "  [5] Generate cluster HTML dashboard"
    Write-Host "  [6] Exit (do nothing)"
    Write-Host "  [7] Dashboard + Push to WUG"
    Write-Host ""
    $choice = Read-Host -Prompt "Choice [1-7]"
}

if ($choice -eq '7') { $actionsToRun = @('5', '1') }
else { $actionsToRun = @($choice) }

foreach ($currentChoice in $actionsToRun) {
switch ($currentChoice) {
    '1' {
        # ---------------------------------------------------------------- Push
        $uncoveredTargets = @($clusterTargets | Where-Object {
            $candidate = $_
            $short = if ($candidate -notmatch '^\d{1,3}(\.\d{1,3}){3}$' -and $candidate -match '^([^.]+)\.') { $Matches[1] } else { $candidate }
            -not $coveredTargets.ContainsKey($candidate) -and -not $coveredTargets.ContainsKey($short)
        })
        if ($uncoveredTargets.Count) {
            throw "MSCluster discovery did not cover target(s) $($uncoveredTargets -join ', '); no WUG push was started."
        }
        if ($incompleteInventory.Count -and $Action -notin @('PushToWUG', 'DashboardAndPush')) {
            throw "MSCluster inventory was incomplete for $(@($incompleteInventory.Keys) -join ', '); no WUG push was started."
        }
        $plannedNames = @{}
        $plannedAddresses = @{}
        foreach ($dev in $devicePlan.Values) {
            if (-not $dev.Name -or -not $dev.IP -or $dev.IP -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
                throw "MSCluster device '$($dev.Name)' has no usable name or IPv4 address; no WUG push was started."
            }
            if ($plannedNames.ContainsKey($dev.Name) -or $plannedAddresses.ContainsKey($dev.IP)) {
                throw "MSCluster plan has duplicate device name '$($dev.Name)' or address '$($dev.IP)'; no WUG push was started."
            }
            $plannedNames[$dev.Name] = $true
            $plannedAddresses[$dev.IP] = $true
        }
        Write-Host ""
        Write-Host "Loading WhatsUpGoldPS module..." -ForegroundColor Cyan
        try {
            $repoRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
            $repoPsd1 = Join-Path $repoRoot 'WhatsUpGoldPS.psd1'
            if (Test-Path $repoPsd1) { Import-Module $repoPsd1 -Force -ErrorAction Stop }
            else { Import-Module WhatsUpGoldPS -ErrorAction Stop }

            # The module loads a private copy of the discovery helpers. Reload
            # the current standalone helper after module import so this setup
            # script uses the same implementation that was just validated.
            . $discoveryHelpersPath
        }
        catch {
            Write-Error "Could not load WhatsUpGoldPS module. Is it installed? $_"
            return
        }

        $apiResponsePath = Join-Path $PSScriptRoot '..\..\functions\Get-WUGAPIResponse.ps1'
        if (Test-Path $apiResponsePath) { . $apiResponsePath }

        if ($WUGServer -or -not $global:WUGBearerHeaders -or -not $global:WhatsUpServerBaseURI) {
            try {
                if ($WUGCredential -and $WUGServer) {
                    Connect-WUGServer -serverUri $WUGServer -Credential $WUGCredential -IgnoreSSLErrors
                }
                elseif ($WUGServer) {
                    Connect-WUGServer -serverUri $WUGServer -IgnoreSSLErrors
                }
                else {
                    Connect-WUGServer -AutoConnect -IgnoreSSLErrors
                }
            }
            catch {
                Write-Error "Failed to connect to WhatsUp Gold: $_"
                return
            }
        }

        if ($global:ignoreSSLErrors -and $PSVersionTable.PSEdition -eq 'Core') {
            if ($null -eq $script:PSDefaultParameterValues) { $script:PSDefaultParameterValues = @{} }
            $script:PSDefaultParameterValues['Invoke-RestMethod:SkipCertificateCheck'] = $true
            $script:PSDefaultParameterValues['Invoke-WebRequest:SkipCertificateCheck'] = $true
        }

        $wugWindowsCredentialName = "MSCluster WMI - $clusterName"
        $wugWindowsCredential = Get-MSClusterWUGCredential -Name $wugWindowsCredentialName `
            -UserName $WUGWindowsUser -Credential $wmiCred
        $wugWindowsCredentialId = $wugWindowsCredential.Id

        $libraryStats = Invoke-WUGDiscoverySync -Plan $plan -LibraryOnly -Confirm:$false -ErrorAction Stop
        if (-not $libraryStats -or $libraryStats.Failed) {
            throw 'MSCluster monitor library synchronization failed; no devices were created or updated.'
        }
        $activeLibrary = Get-WUGMonitorLibraryMap -Type active
        $performanceLibrary = Get-WUGMonitorLibraryMap -Type performance
        foreach ($item in $plan) {
            if (($item.ItemType -eq 'ActiveMonitor' -and -not $activeLibrary.ContainsKey($item.Name)) -or
                ($item.ItemType -eq 'PerformanceMonitor' -and -not $performanceLibrary.ContainsKey($item.Name))) {
                throw "MSCluster monitor '$($item.Name)' is missing from the WUG library."
            }
        }

        $msClusterGroupName = 'MSCluster-WhatsUpGoldPS'
        $msClusterGroupId = $null

        Write-Host ""
        Write-Host "Reconciling cluster devices in WUG..." -ForegroundColor Cyan

        $wugDeviceMap   = @{}
        $devicesCreated = 0
        $devicesFound   = 0
        $existingDevices = @{}
        $newDeviceKeys = [System.Collections.Generic.List[string]]::new()
        $matchedIds = @{}

        foreach ($key in $devicePlan.Keys) {
            $dev = $devicePlan[$key]
            $existingDevice = Find-MSClusterWUGDevice -Name $dev.Name -Address $dev.IP
            if ($existingDevice) {
                $id = [string]$existingDevice.id
                if ($matchedIds.ContainsKey($id)) { throw "Multiple MSCluster devices match WUG device $id." }
                $matchedIds[$id] = $true
                $existingDevices[$key] = $existingDevice
            }
            else {
                $newDeviceKeys.Add($key)
            }
        }

        foreach ($key in $newDeviceKeys) {
            $dev = $devicePlan[$key]
            if ($dev.Type -eq 'Role') {
                $note = "Clustered role '$($dev.Attrs['MSCluster.ResourceGroup'])' in cluster '$($dev.Cluster)'. " +
                        "This device owns SHARED cluster resources and follows the role across failover. " +
                        "Node-local resources belong on the node devices."
            }
            else {
                $note = "Failover cluster node in cluster '$($dev.Cluster)'. " +
                        "This device owns NODE-LOCAL resources. Shared role resources belong on the role virtual IP devices."
            }

            $splat = @{
                displayName   = $dev.Name
                DeviceAddress = $dev.IP
                Hostname      = $dev.Name
                Brand         = 'Microsoft'
                OS            = 'Windows'
                Note          = $note
                NoDefaultActiveMonitor = $true
                CredentialWindows = $wugWindowsCredentialName
            }
            if ($DeviceGroupName) { $splat['GroupName'] = $DeviceGroupName }

            Write-Host "  [CREATE] $($dev.Name) ($($dev.IP)) [$($dev.Type)]" -ForegroundColor White
            try {
                $newDevice = Add-WUGDeviceTemplate @splat -Confirm:$false -ErrorAction Stop
                $newId = if ($newDevice.idMap) { @($newDevice.idMap)[0].resultId } else { $newDevice.resultId }
                if (-not $newId -or $matchedIds.ContainsKey([string]$newId)) {
                    throw "WUG returned no unique device ID for '$($dev.Name)'."
                }
                $matchedIds[[string]$newId] = $true
                $wugDeviceMap[$key] = $newId
                $devicesCreated++
                Write-Host "           Created (ID: $newId)" -ForegroundColor Green
                $desiredAddresses = if (@($dev.IPs).Count -gt 0) { @($dev.IPs) } else { @($dev.IP) }
                Sync-MSClusterDeviceInterfaces -DeviceId ([int]$newId) -DeviceName $dev.Name -Addresses $desiredAddresses
            }
            catch {
                throw "Failed to create or configure device '$($dev.Name)' ($($dev.IP)): $_"
            }
        }

        foreach ($key in $existingDevices.Keys) {
            $dev = $devicePlan[$key]
            $existingDevice = $existingDevices[$key]
            $wugDeviceMap[$key] = $existingDevice.id
            $devicesFound++
            Write-Host "  [EXISTS] $($dev.Name) (ID: $($existingDevice.id)) [$($dev.Type)]" -ForegroundColor Gray
            Sync-MSClusterPrimaryInterface -DeviceId ([int]$existingDevice.id) -DeviceName $dev.Name -Address $dev.IP
            $desiredAddresses = if (@($dev.IPs).Count -gt 0) { @($dev.IPs) } else { @($dev.IP) }
            Sync-MSClusterDeviceInterfaces -DeviceId ([int]$existingDevice.id) -DeviceName $dev.Name -Addresses $desiredAddresses
        }

        if ($DeviceGroupName -and $newDeviceKeys.Count) {
            $groups = @(Get-WUGDeviceGroup -SearchValue $DeviceGroupName -GroupType all -View detail -ErrorAction Stop |
                Where-Object { $_.Name -eq $DeviceGroupName })
            if ($groups.Count -ne 1 -or -not $groups[0].Id) {
                throw "Could not uniquely resolve requested device group '$DeviceGroupName'."
            }
            $groupDevices = @(Get-WUGDeviceGroup -ConfigGroupId $groups[0].Id -GroupDevices -GroupDevicesView id -ErrorAction Stop |
                ForEach-Object { [string]$_.id })
            $missing = @($newDeviceKeys | Where-Object { $groupDevices -notcontains [string]$wugDeviceMap[$_] })
            if ($missing.Count) { throw "Requested device group '$DeviceGroupName' is missing newly created device(s): $($missing -join ', ')." }
        }

        # Bind every plan item to its resolved device
        foreach ($key in $devicePlan.Keys) {
            if (-not $wugDeviceMap.ContainsKey($key)) { continue }
            $wugId = $wugDeviceMap[$key]
            foreach ($item in $devicePlan[$key].Items) {
                $item.DeviceId = $wugId
            }
        }

        foreach ($wugId in @($wugDeviceMap.Values | Select-Object -Unique)) {
            $assigned = @(Get-WUGDeviceCredential -DeviceId ([string]$wugId) -Type windows -ErrorAction Stop)
            if (-not @($assigned | Where-Object { $_.id -eq $wugWindowsCredentialId -or $_.credentialId -eq $wugWindowsCredentialId }).Count) {
                $confirmation = Set-WUGDeviceCredential -DeviceId ([string]$wugId) -CredentialId ([string]$wugWindowsCredentialId) -Assign -Confirm:$false -ErrorAction Stop
                if (-not $confirmation -or -not $confirmation.success) { throw "WUG did not confirm Windows credential assignment on device $wugId." }
                $assigned = @(Get-WUGDeviceCredential -DeviceId ([string]$wugId) -Type windows -ErrorAction Stop)
                if (-not @($assigned | Where-Object { $_.id -eq $wugWindowsCredentialId -or $_.credentialId -eq $wugWindowsCredentialId }).Count) {
                    throw "Windows credential is not assigned to device $wugId."
                }
            }
        }

        Write-Host ""
        Write-Host "Devices: $devicesCreated created, $devicesFound existing" -ForegroundColor Cyan

        # ------------------------------------------------------------------
        # Scan first, then rename, then add the cluster monitors.
        #
        # A rescan is what pulls in the role-derived built-ins (CPU, Disk,
        # Memory, Ping, interfaces), and it rewrites the display name from
        # whatever the scan resolved - which for a role VIP is the node that
        # currently owns it. Running it before the cluster monitors are
        # attached means the scan can never disturb them and nothing has to
        # wait on a scan after the fact.
        # ------------------------------------------------------------------
        $allDeviceIds = @($wugDeviceMap.Values | Select-Object -Unique | ForEach-Object { [int]$_ })

        if ($allDeviceIds.Count -gt 0) {
            $clusterGroup = Sync-WUGDiscoveryDeviceGroup -Name $msClusterGroupName -DeviceId $allDeviceIds `
                -Description 'Devices managed by WhatsUpGoldPS Microsoft Failover Cluster discovery.' -Confirm:$false
            if (-not $clusterGroup -or $clusterGroup.Error -or -not $clusterGroup.GroupId) {
                throw "Could not synchronize the MSCluster device group: $($clusterGroup.Error)"
            }
            $msClusterGroupId = $clusterGroup.GroupId
            if ($msClusterGroupId) {
                Write-Host "  Using WUG device group '$msClusterGroupName' (ID: $msClusterGroupId); added $($clusterGroup.Added) device(s)." -ForegroundColor Gray
            }
            else {
                Write-Warning "  Device refreshes will use the per-device endpoint."
            }

            Write-Host ""
            Write-Host "Applying device roles..." -ForegroundColor Cyan
            $roleDeviceList = @($allDeviceIds | ForEach-Object { [string]$_ })

            try {
                $primaryBody = @{ devices = $roleDeviceList; name = $PrimaryRole } | ConvertTo-Json -Depth 4
                $roleResult = Set-WUGDeviceRole -BatchDeviceRole -RoleKind primary -Body $primaryBody -Confirm:$false -ErrorAction Stop
                if (-not $roleResult -or -not $roleResult.success -or $roleResult.errors -or
                    $roleResult.resourcesNotAllowed -or $roleResult.resourcesWithErros -or
                    $roleResult.limitReached -or $roleResult.maximumReached) { throw 'WUG did not confirm the primary role batch.' }
                Write-Host "  Primary role '$PrimaryRole' applied to $($roleDeviceList.Count) device(s)." -ForegroundColor Green
            }
            catch {
                throw "Failed to apply primary role '$PrimaryRole': $_"
            }

            if ($SubRole.Count -gt 0) {
                try {
                    $subRoleBody = @{
                        devices   = $roleDeviceList
                        operation = 'add'
                        subroles  = @($SubRole)
                    } | ConvertTo-Json -Depth 4
                    $roleResult = Set-WUGDeviceRole -BatchDeviceRole -RoleKind sub-role -Body $subRoleBody -Confirm:$false -ErrorAction Stop
                    if (-not $roleResult -or -not $roleResult.success -or $roleResult.errors -or
                        $roleResult.resourcesNotAllowed -or $roleResult.resourcesWithErros -or
                        $roleResult.limitReached -or $roleResult.maximumReached) { throw 'WUG did not confirm the sub-role batch.' }
                    Write-Host "  Sub-roles applied: $($SubRole -join ', ')" -ForegroundColor Green
                }
                catch {
                    throw "Failed to apply sub-roles: $_"
                }
            }

            foreach ($devId in $allDeviceIds) {
                $roles = @(Get-WUGDeviceRole -DeviceId $devId -ErrorAction Stop)
                $primaryMatches = @($roles | Where-Object {
                    $_.kind -eq 'role' -and ($_.name -eq $PrimaryRole -or $_.alternateName -eq $PrimaryRole -or $_.id -eq $PrimaryRole)
                })
                if (-not $primaryMatches.Count) { throw "Primary role '$PrimaryRole' is not assigned to device $devId." }
                foreach ($role in $SubRole) {
                    $subMatches = @($roles | Where-Object {
                        $_.kind -eq 'subRole' -and ($_.name -eq $role -or $_.alternateName -eq $role -or $_.id -eq $role)
                    })
                    if (-not $subMatches.Count) { throw "Sub-role '$role' is not assigned to device $devId." }
                }
            }

            # Only scan what is actually incomplete. A device that already
            # carries its role-derived performance monitors learned nothing
            # from another scan, so a rerun against a healthy cluster costs
            # one read per device instead of a full scan cycle.
            $scanDeviceIds = [System.Collections.Generic.List[int]]::new()
            if ($SkipRescan) {
                Write-Host "  Rescan skipped (-SkipRescan)." -ForegroundColor DarkGray
            }
            else {
                foreach ($devId in $allDeviceIds) {
                    $perfCount = 0
                    try {
                        $perfUri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$devId/monitors/-?type=performance&view=basic"
                        $perfResponse = Get-WUGAPIResponse -Uri $perfUri -Method GET -ErrorAction Stop
                        if (-not $perfResponse -or -not $perfResponse.PSObject.Properties['data']) {
                            throw 'WUG returned an invalid performance monitor response.'
                        }
                        $perfCount = @($perfResponse.data | Where-Object { $_ }).Count
                    }
                    catch {
                        throw "Could not read performance monitors for device ${devId}: $_"
                    }

                    if ($perfCount -gt 0) {
                        Write-Host "  Device $devId already scanned ($perfCount performance monitor(s)); no rescan needed." -ForegroundColor DarkGray
                    }
                    else {
                        $scanDeviceIds.Add($devId)
                    }
                }
            }

            if ($scanDeviceIds.Count -gt 0) {
                Write-Host ""
                $refreshTarget = if ($msClusterGroupId) { "group '$msClusterGroupName'" } else { "$($scanDeviceIds.Count) device(s)" }
                Write-Host "Queuing rescan for $refreshTarget..." -ForegroundColor Cyan
                try {
                    if ($msClusterGroupId) {
                        $groupRefreshResult = Invoke-WUGDeviceRefresh -GroupId $msClusterGroupId `
                            -IncludeAssignedRoles 'true' `
                            -AddUseInRescanActiveMonitor 'true' `
                            -Confirm:$false -ErrorAction Stop
                        if ($groupRefreshResult -is [string]) {
                            $scanIds = @($groupRefreshResult)
                        }
                        elseif ($groupRefreshResult.data.id) {
                            $scanIds = @($groupRefreshResult.data.id)
                        }
                        else {
                            $scanIds = @()
                        }
                        Write-Host "  Group rescan queued for '$msClusterGroupName'." -ForegroundColor Green
                    }
                    else {
                        $scanIds = @(Invoke-WUGDeviceRefresh -DeviceId @($scanDeviceIds) `
                            -IncludeAssignedRoles 'true' `
                            -AddUseInRescanActiveMonitor 'true' `
                            -Confirm:$false -ErrorAction Stop)
                        Write-Host "  Rescan queued for: $(@($scanDeviceIds) -join ', ')" -ForegroundColor Green
                    }
                    $scanIds = @($scanIds | Where-Object { $_ })
                    if ($scanIds.Count -eq 0) { throw 'WUG did not return a scan ID.' }
                    Write-Host "  Scan IDs: $($scanIds -join ', ')" -ForegroundColor Gray
                }
                catch {
                    throw "Failed to queue rescan: $_"
                }

                # A rescan renames a role VIP to whichever node currently owns
                # it, so names are corrected once the queue drains.
                Write-Host "  Waiting for rescan to finish (up to $RescanTimeoutMinutes min)..." -ForegroundColor Gray
                Wait-MSClusterDeviceScans -ScanId $scanIds -TimeoutMinutes $RescanTimeoutMinutes
                Write-Host "  Rescan finished." -ForegroundColor Green
            }
            elseif (-not $SkipRescan) {
                Write-Host ""
                Write-Host "All devices are already scanned; skipping rescan." -ForegroundColor DarkGray
            }

            Write-Host ""
            Write-Host "Setting display names..." -ForegroundColor Cyan
            foreach ($key in $wugDeviceMap.Keys) {
                $devId   = $wugDeviceMap[$key]
                $devName = $devicePlan[$key].Name
                if (-not $devName) { continue }
                try {
                    $nameSplat = @{
                        DeviceId    = [int]$devId
                        DisplayName = $devName
                    }
                    # A role VIP resolves to whichever node owns it, so stop WUG
                    # renaming it from scan data on its own schedule.
                    if ($devicePlan[$key].Type -eq 'Role') { $nameSplat['keepDetailsCurrent'] = $false }
                    Set-WUGDeviceProperties @nameSplat -Confirm:$false -ErrorAction Stop | Out-Null
                }
                catch {
                    throw "Failed to set display name on device ${devId}: $_"
                }

                $actualName = $null
                try {
                    $actualName = (Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/${devId}?view=card" -Method GET -ErrorAction Stop).data.name
                }
                catch { throw "Could not verify display name on device ${devId}: $_" }

                if ($actualName -eq $devName) {
                    Write-Host "  $devId -> $devName" -ForegroundColor Gray
                }
                else {
                    throw "Device $devId shows '$actualName' but should be '$devName'."
                }
            }
        }

        # The cluster monitors go on last, after the scan and the rename, so
        # nothing downstream can overwrite them.
        Write-Host ""
        Write-Host "Syncing cluster monitors..." -ForegroundColor Cyan

        $syncSplat = @{ Plan = $plan; AssignmentsOnly = $true }
        if ($PSBoundParameters.ContainsKey('PollingIntervalSeconds')) { $syncSplat['PollingIntervalSeconds'] = $PollingIntervalSeconds }
        if ($PSBoundParameters.ContainsKey('PollingIntervalMinutes')) { $syncSplat['PerfPollingIntervalMinutes'] = $PollingIntervalMinutes }
        $result = Invoke-WUGDiscoverySync @syncSplat
        if (-not $result -or $result.Failed) {
            throw "MSCluster monitor synchronization failed: $($result.Failed) item(s)."
        }
        Assert-MSClusterMonitorAssignments -Plan $plan -ActiveLibrary $activeLibrary -PerformanceLibrary $performanceLibrary

        Write-Host ""
        Write-Host "=== Push Complete ===" -ForegroundColor Cyan
        Write-Host "  Devices in WUG:               $($wugDeviceMap.Count)" -ForegroundColor White
        Write-Host "  Active monitors created:      $($libraryStats.ActiveCreated)" -ForegroundColor White
        Write-Host "  Performance monitors created: $($libraryStats.PerfCreated)" -ForegroundColor White
        Write-Host "  Assigned to devices:          $($result.Assigned)" -ForegroundColor White
        Write-Host "  Skipped (already exist):      $($result.Skipped)" -ForegroundColor White
        Write-Host "  Attributes set:               $($result.AttrsUpdated)" -ForegroundColor White
        if ($result.Failed -gt 0) {
            Write-Host "  Failed:                       $($result.Failed)" -ForegroundColor Red
        }
        Write-Host ""
        Write-Host "  Shared role resources are on the virtual IP devices; node-local resources are on the nodes." -ForegroundColor Gray
        Write-Host ""
    }
    '2' {
        $jsonPath = Join-Path $OutputDir "MSCluster-Discovery-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"
        $plan | Export-DiscoveryPlan -Format JSON -Path $jsonPath -IncludeParams
        Write-Host "Exported to: $jsonPath" -ForegroundColor Green
    }
    '3' {
        $csvPath = Join-Path $OutputDir "MSCluster-Inventory-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
        $inventory | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
        Write-Host "Exported to: $csvPath" -ForegroundColor Green

        $planCsvPath = Join-Path $OutputDir "MSCluster-Plan-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
        $plan | Export-DiscoveryPlan -Format CSV -Path $planCsvPath
        Write-Host "Plan exported to: $planCsvPath" -ForegroundColor Green
    }
    '4' {
        Write-Host ""
        Write-Host "--- Cluster inventory ---" -ForegroundColor Cyan
        $inventory | Format-Table -AutoSize
        Write-Host "--- Monitor plan ---" -ForegroundColor Cyan
        $plan | Export-DiscoveryPlan -Format Table
    }
    '5' {
        $dashPath = Join-Path $OutputDir 'MSCluster-Dashboard.html'

        if (-not (Get-Command -Name 'Export-DynamicDashboardHtml' -ErrorAction SilentlyContinue)) {
            Write-Warning "Dashboard generator not available. Exporting JSON instead."
            $jsonPath = Join-Path $OutputDir "MSCluster-Inventory-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"
            $inventory | ConvertTo-Json -Depth 5 | Set-Content -Path $jsonPath -Encoding UTF8
            Write-Host "JSON exported: $jsonPath" -ForegroundColor Green
            break
        }

        Export-MSClusterDashboardHtml -DashboardData $inventory `
            -OutputPath $dashPath `
            -ReportTitle "Failover Cluster: $clusterName" | Out-Null

        Write-Host "Dashboard generated: $dashPath" -ForegroundColor Green
        Write-Host "  Nodes: $($nodeDevices.Count) | Roles: $($roleDevices.Count) | Monitors: $($plan.Count)" -ForegroundColor Gray

        $nmConsolePaths = @(
            "${env:ProgramFiles(x86)}\Ipswitch\WhatsUp\Html\NmConsole"
            "${env:ProgramFiles}\Ipswitch\WhatsUp\Html\NmConsole"
        )
        $nmConsolePath = if (-not $SkipDashboardDeployment) { $nmConsolePaths | Where-Object { Test-Path $_ } | Select-Object -First 1 }
        if ($nmConsolePath) {
            $wugDashDir = Join-Path $nmConsolePath 'dashboards'
            if (-not (Test-Path $wugDashDir)) { New-Item -ItemType Directory -Path $wugDashDir -Force | Out-Null }
            try {
                Copy-Item -Path $dashPath -Destination (Join-Path $wugDashDir 'MSCluster-Dashboard.html') -Force
                Write-Host "Copied to WUG: /NmConsole/dashboards/MSCluster-Dashboard.html" -ForegroundColor Green
            }
            catch {
                Write-Warning "Could not copy to NmConsole (run as admin?): $_"
            }
            if (Get-Command -Name 'Deploy-DashboardWebConfig' -ErrorAction SilentlyContinue) {
                Deploy-DashboardWebConfig -Path $wugDashDir
            }
        }
    }
    '6' {
        Write-Host "No action taken." -ForegroundColor Gray
    }
    default {
        Write-Warning "Invalid choice '$currentChoice'."
    }
}
} # end foreach actionsToRun

Write-Host ""
Write-Host "=== Failover Cluster Discovery Complete ===" -ForegroundColor Cyan
Write-Host ""

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDpmx35Y/NSvNtt
# e/DkvyQysmEK429etBmfoCRCPZw4yaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBh
# +uAq6Fpwku+gjEeOKrEej3aPCGEx4I8URJyreR2K2DANBgkqhkiG9w0BAQEFAASC
# AgCWpCTQBcWo9YHpA2bBKfIBATg5D5Gud8Nfj85YRXrZmoUchLcYdIqWgSsYgY/S
# 1wSbjPAvfHxS5ofWQPkhjZLibhYbdB6MvX/EiZCPew1GzIewVVijKpgxKbbEevdW
# bYYEzjm1L1wtiLGW2eAXnAlQ19SdRaP7/DzaGmPPJUzGwaiZmhxFWF8KL0ChA05L
# jVAb0/bbg/oqcwxR+5V1mgWkHAzAubuydlnpNJ8I1bQ4pvzyN0ym3KUBOhUJMwun
# pPIQj2Vp+H4j8H9Fi3/f5nmZNUo6kTQ9y3oT5oUBXnknkuhyucGBjlNMGf7c26P9
# iAN3jDdXeb1CIClp556lWINXIk3arjQjHm4Y8OcHlKlSNAw3qCxU7yjpi0AJoYnH
# g2P4NPSk1rypxe+KcJncsIKvuQPD/YelNmzLnZ0GNBWVgKBkry+8ly1J7zUJFIog
# Avs7mNKcknHd+FjOf0nE5kMYsQq+B4i4vxw+7D1JZWjuh7Hhzdx++WDpbWK0ndmd
# CLEPtkpkZol0NAf5C0Wzc9Q5Bql/WHyuFapCPJKgyYAZZPPpCFaTU2gC0arV1fQb
# 1PDOQcHmY9TbIEpKsZ37naTgywKjzrt/kDeW4uiXB24+vWILoNFtuu8+/WMbQ2UM
# yOPYJSf+Ie5+23PcPRqXabLFcfxtqZsKrVjhrUh9GhdJUqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDEwMDQwMTlaMC8GCSqGSIb3DQEJBDEiBCCrmFeM0aj6
# zIV44VzBSGnMKxLcnruRQ9NCc6RqL1LUkzANBgkqhkiG9w0BAQEFAASCAgCRDZnx
# z3EhEs+bgYPdvTvWZ6cJrpXWB86uj8gvrZsRd1pfmFqus5QZ4CqfOroigetmErqW
# 8BrvBIkPWSb9QQuhECZOqO25EG9m42xaVmoGfNm5xbFNYr76TaGdmS2VXNEGN3Jl
# TUF56wmDaDKP9LuTYTGFv87C0vIwygypVelS7SoyHZKVeyn1yEvfrunGNCXVhNsy
# GkFFor/FjJG9tFTzUWjIdJfsRrQQMr7SowyOsP8OZnQRlbaxqTHYFrPKB9Sm9nR7
# eZoqSd1DHO7ZLr+69B0bwTvR7qmd9TThQz7UQaKThqnUe5UqEaj73nGWlrejNqKw
# 0Bb7fcDlJJNa34Kvu51W0fb89uG50+h/YF6JdSbu52f7DpgBTbJWqhUoxRX/s5k/
# Ucfv0EYNC3yx7hOBc4kvYBH4P4tu6CqNNEB1CGo6sLUl9g59KsdmsIlU2ZvwztRm
# ytsdEE6Rd9k720NuBulpys+e6CRNhqQS/rScfedb2fX4oaMpjYx5xngWHq960VlA
# k76kekfehgCRTQC+SUfvllVUi+wjpVuHNJk5c47b75paHd1EkY/x3wLx1urnCj+F
# aImn6lJt0Y8vfqqON6h9KNtG6QmilvoAX1J2fOQBawCyp2ybU2cGeOju08j2hI5+
# ZCRH4rmVHs5V41/mDkawIyxt/PC3U7uc1Si3eg==
# SIG # End signature block
