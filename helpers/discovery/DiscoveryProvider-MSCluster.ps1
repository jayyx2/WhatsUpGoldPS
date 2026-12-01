<#
.SYNOPSIS
    Microsoft Windows Server Failover Cluster (WSFC/MSCS) discovery provider.

.DESCRIPTION
    Registers an 'MSCluster' discovery provider that probes the root\MSCluster WMI
    namespace on a cluster node and returns the whole cluster inventory plus a
    validated monitor plan.

    Discovers:
      - The cluster itself: name, FQDN, functional level, upgrade version, admin
        access point, dynamic quorum, shared volume root, S2D state, CSV balancer
      - Heartbeat tuning: same/cross subnet delay and threshold, route history
      - Quorum health: witness resource type and state, per-node vote weights, and
        the total vote count, with a warning when an even vote count has no witness
      - Every node: state, cluster network IP, OS build, drain status, status text,
        with a warning when node builds differ outside a rolling upgrade
      - Every resource group / clustered role, with its virtual network name (VNN),
        virtual IP address(es), failover policy (auto-failback, threshold, period,
        priority), anti-affinity classes and preferred owners
      - Every cluster resource: type, state, owner group, owner node, and its
        restart / IsAlive / LooksAlive policy, flagging anything not Online
      - SQL Server Failover Cluster Instances and Always On AG listeners
      - Installed cluster resource types and unassigned available disks
      - Cluster networks with role, mask and metric, warning on a single or absent
        cluster-communication network
      - Cluster shared volumes including redirected access, maintenance mode, fault
        and backup state, warning on redirected or in-maintenance volumes
      - Cluster disk capacity: path, label, file system, mount points, percent free
      - Cluster performance counter classes present on each node, validated to
        actually return data

    Monitor plan and the shared-vs-local split:
            - NODE devices receive the Cluster Service check, Hyper-V VMMS when the
                cluster contains virtual-machine resources, and validated cluster counters.
            - ROLE devices receive role availability and Windows service checks for
                clustered resources, including SQL Server and generic clustered services.

    A clustered role only becomes a WUG device if it owns an IPv4 virtual IP.
    Roles without one are still reported in the inventory.

    Prerequisites:
      1. DiscoveryHelpers.ps1 loaded first
      2. WMI/DCOM access to at least one cluster node
      3. Credentials with local administrator rights on the node

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Requires: DiscoveryHelpers.ps1 loaded first, PowerShell 5.1+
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

# Dynamic dashboard generator (used by Export-MSClusterDashboardHtml)
$msClusterDynDash = Join-Path (Split-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) -Parent) 'reports\Export-DynamicDashboardHtml.ps1'
if (Test-Path $msClusterDynDash) { . $msClusterDynDash }

# ============================================================================
# MS Failover Cluster Discovery Provider
# ============================================================================

Register-DiscoveryProvider -Name 'MSCluster' `
    -MatchAttribute 'DiscoveryHelper.MSCluster' `
    -AuthType 'BasicAuth' `
    -DefaultPort 135 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $false `
    -DiscoverScript {
        param($ctx)

        $items   = @()
        $targets = @($ctx.DeviceIP)

        # MSCluster_Node / MSCluster_Resource / MSCluster_ResourceGroup state values
        $nodeStateMap = @{
            -1 = 'Unknown'; 0 = 'Up'; 1 = 'Down'; 2 = 'Paused'; 3 = 'Joining'
        }
        $resourceStateMap = @{
            -1 = 'Unknown'; 0 = 'Inherited'; 1 = 'Initializing'; 2 = 'Online'; 3 = 'Offline'
            4 = 'Failed'; 128 = 'Pending'; 129 = 'OnlinePending'; 130 = 'OfflinePending'
        }
        $groupStateMap = @{
            -1 = 'Unknown'; 0 = 'Online'; 1 = 'Offline'; 2 = 'Failed'; 3 = 'PartialOnline'; 4 = 'Pending'
        }

        # Perf counter members that carry no monitoring value. WMI system properties
        # (__GENUS and friends) and the PowerShell adapter members are filtered too.
        $skipProperties = @(
            'Caption', 'Description', 'Name', 'PSComputerName',
            'Frequency_Object', 'Frequency_PerfTime', 'Frequency_Sys100NS',
            'Timestamp_Object', 'Timestamp_PerfTime', 'Timestamp_Sys100NS',
            'Scope', 'Path', 'Options', 'ClassPath', 'Properties', 'SystemProperties',
            'Qualifiers', 'Site', 'Container'
        )

        # --- Resolve credential (same shapes the other WMI providers accept) ---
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

        # --- Connect to root\MSCluster over CIM ---
        # Get-WmiObject returns the embedded PrivateProperties object as an empty
        # string, which silently loses every virtual IP, virtual name and SQL
        # instance name. CIM materialises it properly, so the cluster inventory
        # goes over a CIM session. DCOM is tried first because WSMan needs
        # Kerberos or an HTTPS/TrustedHosts setup that clusters often lack.
        function Connect-MSClusterCim {
            param([string]$Target, [PSCredential]$Cred)

            $isLocal = ($Target -eq 'localhost' -or $Target -eq '.' -or $Target -eq '127.0.0.1' -or
                        $Target -eq '::1' -or $Target -eq $env:COMPUTERNAME)
            if ($isLocal) { return @{ Session = $null; IsLocal = $true; Method = 'Local' } }

            foreach ($proto in @('Dcom', 'Wsman')) {
                try {
                    $opt = New-CimSessionOption -Protocol $proto
                    $s = New-CimSession -ComputerName $Target -Credential $Cred -SessionOption $opt -ErrorAction Stop
                    return @{ Session = $s; IsLocal = $false; Method = $proto }
                }
                catch {
                    Write-Verbose "CIM $proto to ${Target} failed: $($_.Exception.Message)"
                }
            }
            return $null
        }

        function Get-MSClusterInstance {
            param($Conn, [string]$Class, [int]$Retries = 3)
            $splat = @{ Namespace = 'root\MSCluster'; ClassName = $Class; ErrorAction = 'Stop' }
            if ($Conn -and $Conn.Session) { $splat.CimSession = $Conn.Session }

            # DCOM to a cluster intermittently returns "The remote procedure call
            # failed", so a single failure is not treated as an empty class.
            $lastError = $null
            for ($attempt = 1; $attempt -le $Retries; $attempt++) {
                try { return @(Get-CimInstance @splat) }
                catch {
                    $lastError = $_
                    Write-Verbose "$Class attempt $attempt/$Retries failed: $($_.Exception.Message)"
                    if ($attempt -lt $Retries) { Start-Sleep -Milliseconds (400 * $attempt) }
                }
            }
            throw $lastError
        }

        function Get-MSClusterQueryResult {
            param($Conn, [string]$Query, [int]$Retries = 3)
            $splat = @{ Namespace = 'root\MSCluster'; Query = $Query; ErrorAction = 'Stop' }
            if ($Conn -and $Conn.Session) { $splat.CimSession = $Conn.Session }

            $lastError = $null
            for ($attempt = 1; $attempt -le $Retries; $attempt++) {
                try { return @(Get-CimInstance @splat) }
                catch {
                    $lastError = $_
                    if ($attempt -lt $Retries) { Start-Sleep -Milliseconds (400 * $attempt) }
                }
            }
            throw $lastError
        }

        # --- Build a WMI splat for a target (omits ComputerName/Credential locally) ---
        function New-MSClusterWmiSplat {
            param([string]$Target, [PSCredential]$Cred, [string]$Namespace = 'root\MSCluster')

            $isLocal = ($Target -eq 'localhost' -or $Target -eq '.' -or $Target -eq '127.0.0.1' -or
                        $Target -eq '::1' -or $Target -eq $env:COMPUTERNAME)

            $splat = @{ Namespace = $Namespace; ErrorAction = 'Stop' }
            if (-not $isLocal) {
                $splat.ComputerName = $Target
                if ($Cred) { $splat.Credential = $Cred }
            }
            return $splat
        }

        # --- Read a property off an embedded WMI object without throwing ---
        function Get-MSClusterPrivateProp {
            param($Resource, [string]$PropertyName)
            $value = $null
            try { $value = $Resource.PrivateProperties.$PropertyName } catch { }
            if ($null -eq $value) { return $null }
            return [string]$value
        }

        function ConvertTo-MSClusterStateText {
            param([hashtable]$Map, $Value)
            if ($null -eq $Value) { return 'Unknown' }
            $key = [int]$Value
            if ($Map.ContainsKey($key)) { return $Map[$key] }
            return "State$key"
        }

        # --- Read a set of properties off a WMI object, skipping any that the
        #     build does not expose. Returns an ordered name -> string map. ---
        function Get-MSClusterProps {
            param($Object, [string[]]$Names)

            $out = [ordered]@{}
            if (-not $Object) { return $out }

            $available = @{}
            foreach ($p in $Object.PSObject.Properties) {
                if ($p.MemberType -eq 'Property') { $available[$p.Name] = $true }
            }

            foreach ($n in $Names) {
                if (-not $available.ContainsKey($n)) { continue }
                $v = $null
                try { $v = $Object.$n } catch { continue }
                if ($null -eq $v) { continue }
                if ($v -is [System.Array]) { $v = ($v -join ',') }
                $s = ([string]$v).Trim()
                if ($s -eq '') { continue }
                $out[$n] = $s
            }
            return $out
        }

        # --- Flatten a property map into "Key=Value; Key=Value" ---
        function ConvertTo-MSClusterSummary {
            param([System.Object]$Map, [string[]]$Order)
            if (-not $Map -or $Map.Count -eq 0) { return $null }
            $parts = @()
            $keys = if ($Order) { $Order } else { @($Map.Keys) }
            foreach ($k in $keys) {
                if (-not $Map.Contains($k)) { continue }
                $parts += "$k=$($Map[$k])"
            }
            if ($parts.Count -eq 0) { return $null }
            return ($parts -join '; ')
        }

        # --- Nodes associated with a cluster object (preferred / possible owners) ---
        function Get-MSClusterAssociatedNode {
            param($Conn, [string]$SourceClass, [string]$SourceName)
            $names = @()
            if (-not $SourceName) { return $names }
            try {
                $escaped = $SourceName.Replace('\', '\\').Replace("'", "\'")
                $q = "ASSOCIATORS OF {${SourceClass}.Name='${escaped}'} WHERE ResultClass=MSCluster_Node"
                $names = @(Get-MSClusterQueryResult -Conn $Conn -Query $q | ForEach-Object { [string]$_.Name })
            }
            catch {
                Write-Verbose "Associator query failed for ${SourceClass} '${SourceName}': $($_.Exception.Message)"
            }
            return $names
        }

        # ================================================================
        # Phase 1: Confirm the target is a cluster node, then enumerate
        # ================================================================
        # Invoke-Discovery calls this script once per target, so $targets holds a
        # single host. One node returns the whole cluster; the setup script is
        # responsible for not re-scanning a cluster it has already seen.
        $clusterName = $null
        $seedTarget  = $null
        $conn        = $null
        $clusterObj  = $null

        foreach ($t in $targets) {
            if (-not $t) { continue }
            Write-Host "    Connecting to $t ..." -ForegroundColor DarkGray -NoNewline
            $tryConn = Connect-MSClusterCim -Target $t -Cred $cred
            if (-not $tryConn) {
                Write-Host " no CIM connection" -ForegroundColor DarkYellow
                continue
            }
            Write-Host " $($tryConn.Method)" -ForegroundColor Green -NoNewline

            Write-Host " | reading root\MSCluster ..." -ForegroundColor DarkGray -NoNewline
            try {
                $clusterObj = Get-MSClusterInstance -Conn $tryConn -Class MSCluster_Cluster | Select-Object -First 1
                if ($clusterObj) {
                    $seedTarget  = $t
                    $conn        = $tryConn
                    $clusterName = [string]$clusterObj.Name
                    Write-Host " OK ($clusterName)" -ForegroundColor Green
                    break
                }
                Write-Host " no cluster" -ForegroundColor DarkYellow
            }
            catch {
                Write-Host " unreachable" -ForegroundColor DarkYellow
                Write-Verbose "root\MSCluster on $t : $($_.Exception.Message)"
            }
            if ($tryConn.Session) { Remove-CimSession $tryConn.Session -ErrorAction SilentlyContinue }
        }

        if (-not $clusterObj) {
            Write-Verbose "No failover cluster reachable on: $($targets -join ', ')."
            return $items
        }

        # --- Cluster-wide properties ---
        $quorumPath = $null
        $quorumType = $null
        try { $quorumPath = [string]$clusterObj.QuorumPath } catch { }
        try { $quorumType = [string]$clusterObj.QuorumType } catch { }
        $clusterFunctionalLevel = $null
        try { $clusterFunctionalLevel = [string]$clusterObj.ClusterFunctionalLevel } catch { }

        # Deeper cluster configuration. Property availability varies by OS build,
        # so anything missing is simply left out.
        $clusterCfg = Get-MSClusterProps -Object $clusterObj -Names @(
            'Fqdn', 'Description', 'ClusterFunctionalLevel', 'ClusterUpgradeVersion',
            'AdminAccessPoint', 'DynamicQuorumEnable', 'WitnessDynamicWeight',
            'PreventQuorum', 'EnableSharedVolumes', 'SharedVolumesRoot',
            'S2DEnabled', 'S2DCacheDesiredState', 'BlockCacheSize',
            'SameSubnetDelay', 'SameSubnetThreshold', 'CrossSubnetDelay', 'CrossSubnetThreshold',
            'RouteHistoryLength', 'RequestReplyTimeout',
            'QuorumArbitrationTimeMax', 'QuorumArbitrationTimeMin',
            'DefaultNetworkRole', 'CsvBalancer', 'DrainOnShutdown'
        )

        $heartbeatSummary = ConvertTo-MSClusterSummary -Map $clusterCfg -Order @(
            'SameSubnetDelay', 'SameSubnetThreshold', 'CrossSubnetDelay', 'CrossSubnetThreshold', 'RouteHistoryLength'
        )
        $clusterFqdn = if ($clusterCfg.Contains('Fqdn')) { $clusterCfg['Fqdn'] } else { $null }

        Write-Host "    Reading cluster configuration ..." -ForegroundColor DarkGray
        # --- Resource types installed on the cluster ---
        $resourceTypes = @()
        try {
            $resourceTypes = @(Get-MSClusterInstance -Conn $conn -Class MSCluster_ResourceType |
                ForEach-Object { [string]$_.Name } | Sort-Object -Unique)
        }
        catch {
            Write-Verbose "Could not enumerate MSCluster_ResourceType: $($_.Exception.Message)"
        }

        # --- Disks presented to the cluster but not yet in use ---
        $availableDisks = @()
        try {
            $availableDisks = @(Get-MSClusterInstance -Conn $conn -Class MSCluster_AvailableDisk |
                ForEach-Object { [string]$_.Name } | Where-Object { $_ })
        }
        catch {
            Write-Verbose "MSCluster_AvailableDisk unavailable: $($_.Exception.Message)"
        }

        Write-Host "    Reading nodes ..." -ForegroundColor DarkGray
        # --- Nodes ---
        $nodes = @()
        try {
            $nodes = @(Get-MSClusterInstance -Conn $conn -Class MSCluster_Node)
        }
        catch {
            Write-Warning "Could not enumerate cluster nodes: $($_.Exception.Message)"
        }
        $nodeNames = @($nodes | ForEach-Object { [string]$_.Name })

        # Without nodes there is nothing to build a plan from, and continuing would
        # quietly emit an empty result that looks like a healthy "nothing to do".
        if ($nodes.Count -eq 0) {
            Write-Error "Connected to cluster '$clusterName' but could not enumerate its nodes. This is usually a transient DCOM/RPC failure - re-run, or check RPC connectivity and permissions on $seedTarget."
            if ($conn -and $conn.Session) { Remove-CimSession $conn.Session -ErrorAction SilentlyContinue }
            return $items
        }

        # --- Per-node build and drain detail ---
        $nodeDetail = @{}
        foreach ($n in $nodes) {
            $nName = [string]$n.Name
            $np = Get-MSClusterProps -Object $n -Names @(
                'NodeName', 'Description', 'MajorVersion', 'MinorVersion', 'BuildNumber',
                'CSDVersion', 'NodeHighestVersion', 'NodeLowestVersion',
                'NodeDrainStatus', 'NodeDrainTarget', 'StatusInformation', 'NeedsPreventQuorum'
            )

            $build = $null
            if ($np.Contains('MajorVersion') -and $np.Contains('MinorVersion') -and $np.Contains('BuildNumber')) {
                $build = "$($np['MajorVersion']).$($np['MinorVersion']).$($np['BuildNumber'])"
            }
            elseif ($np.Contains('BuildNumber')) {
                $build = $np['BuildNumber']
            }

            $nodeDetail[$nName] = @{
                Build       = $build
                DrainStatus = if ($np.Contains('NodeDrainStatus')) { $np['NodeDrainStatus'] } else { $null }
                Status      = if ($np.Contains('StatusInformation')) { $np['StatusInformation'] } else { $null }
                Description = if ($np.Contains('Description')) { $np['Description'] } else { $null }
            }
        }

        # A mixed-build cluster is supported only during a rolling upgrade.
        $distinctBuilds = @($nodeDetail.Values | ForEach-Object { $_.Build } | Where-Object { $_ } | Sort-Object -Unique)
        if ($distinctBuilds.Count -gt 1) {
            Write-Warning "Cluster '$clusterName' nodes are running different builds ($($distinctBuilds -join ', ')). Expected only during a rolling upgrade."
        }

        # --- Node IPs from cluster network interfaces ---
        $nodeIPs = @{}
        try {
            foreach ($ni in @(Get-MSClusterInstance -Conn $conn -Class MSCluster_NetworkInterface)) {
                $niNode = [string]$ni.Node
                $niAddr = [string]$ni.Address
                if (-not $niNode -or -not $niAddr) { continue }
                if ($niAddr -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') { continue }
                if (-not $nodeIPs.ContainsKey($niNode)) { $nodeIPs[$niNode] = $niAddr }
            }
        }
        catch {
            Write-Verbose "Could not enumerate MSCluster_NetworkInterface: $($_.Exception.Message)"
        }

        # Fall back to DNS for any node without a cluster-network IP
        foreach ($nn in $nodeNames) {
            if ($nodeIPs.ContainsKey($nn)) { continue }
            try {
                $resolved = [System.Net.Dns]::GetHostAddresses($nn) |
                    Where-Object { $_.AddressFamily -eq 'InterNetwork' } | Select-Object -First 1
                if ($resolved) { $nodeIPs[$nn] = $resolved.IPAddressToString }
            }
            catch {
                Write-Verbose "DNS resolution failed for node ${nn}: $($_.Exception.Message)"
            }
        }

        # --- Cluster networks ---
        # Role: 0 = disabled, 1 = cluster (heartbeat) only, 2 = client only, 3 = both
        $networkRoleMap = @{ 0 = 'Disabled'; 1 = 'ClusterOnly'; 2 = 'ClientOnly'; 3 = 'ClusterAndClient' }
        Write-Host "    Reading networks ..." -ForegroundColor DarkGray
        $clusterNetworks = @()
        try {
            $clusterNetworks = @(Get-MSClusterInstance -Conn $conn -Class MSCluster_Network | ForEach-Object {
                $np = Get-MSClusterProps -Object $_ -Names @('AddressMask', 'Metric', 'AutoMetric', 'Description')
                $roleVal = $null
                try { $roleVal = [int]$_.Role } catch { }
                [PSCustomObject]@{
                    Name        = [string]$_.Name
                    Address     = [string]$_.Address
                    AddressMask = if ($np.Contains('AddressMask')) { $np['AddressMask'] } else { $null }
                    Role        = $roleVal
                    RoleText    = if ($null -ne $roleVal -and $networkRoleMap.ContainsKey($roleVal)) { $networkRoleMap[$roleVal] } else { 'Unknown' }
                    Metric      = if ($np.Contains('Metric')) { $np['Metric'] } else { $null }
                    State       = [int]$_.State
                }
            })
        }
        catch {
            Write-Verbose "Could not enumerate MSCluster_Network: $($_.Exception.Message)"
        }

        $heartbeatNets = @($clusterNetworks | Where-Object { $_.Role -eq 1 -or $_.Role -eq 3 })
        if ($heartbeatNets.Count -eq 1 -and $clusterNetworks.Count -gt 0) {
            Write-Warning "Cluster '$clusterName' has only one cluster-enabled network ($($heartbeatNets[0].Name)). Intra-cluster communication has no redundant path."
        }
        elseif ($heartbeatNets.Count -eq 0 -and $clusterNetworks.Count -gt 0) {
            Write-Warning "Cluster '$clusterName' has no network enabled for cluster communication."
        }

        # --- Cluster shared volumes ---
        Write-Host "    Reading shared volumes ..." -ForegroundColor DarkGray
        $csvVolumes = @()
        try {
            $csvVolumes = @(Get-MSClusterInstance -Conn $conn -Class MSCluster_ClusterSharedVolume | ForEach-Object {
                $cp = Get-MSClusterProps -Object $_ -Names @(
                    'VolumeFriendlyName', 'RedirectedAccess', 'MaintenanceMode', 'FaultState',
                    'BackupState', 'BlockRedirectedIOReason', 'FileSystemRedirectedIOReason'
                )
                [PSCustomObject]@{
                    Name             = [string]$_.Name
                    VolumeName       = [string]$_.VolumeName
                    FriendlyName     = if ($cp.Contains('VolumeFriendlyName')) { $cp['VolumeFriendlyName'] } else { $null }
                    State            = [int]$_.State
                    RedirectedAccess = if ($cp.Contains('RedirectedAccess')) { $cp['RedirectedAccess'] } else { $null }
                    MaintenanceMode  = if ($cp.Contains('MaintenanceMode')) { $cp['MaintenanceMode'] } else { $null }
                    FaultState       = if ($cp.Contains('FaultState')) { $cp['FaultState'] } else { $null }
                    BackupState      = if ($cp.Contains('BackupState')) { $cp['BackupState'] } else { $null }
                }
            })
        }
        catch {
            Write-Verbose "MSCluster_ClusterSharedVolume unavailable: $($_.Exception.Message)"
        }

        # Redirected I/O routes every write through the coordinator node and is a
        # well known throughput cliff, so it is worth saying out loud.
        $redirectedCsv = @($csvVolumes | Where-Object { $_.RedirectedAccess -eq 'True' -or $_.RedirectedAccess -eq '1' })
        if ($redirectedCsv.Count -gt 0) {
            Write-Warning "Cluster '$clusterName' CSV(s) in redirected access mode: $(@($redirectedCsv | ForEach-Object { $_.Name }) -join ', ')"
        }
        $maintCsv = @($csvVolumes | Where-Object { $_.MaintenanceMode -eq 'True' -or $_.MaintenanceMode -eq '1' })
        if ($maintCsv.Count -gt 0) {
            Write-Warning "Cluster '$clusterName' CSV(s) in maintenance mode: $(@($maintCsv | ForEach-Object { $_.Name }) -join ', ')"
        }

        # --- Cluster disks (capacity is a common cluster outage cause) ---
        Write-Host "    Reading cluster disks ..." -ForegroundColor DarkGray
        $clusterDisks = @()
        try {
            $clusterDisks = @(Get-MSClusterInstance -Conn $conn -Class MSCluster_DiskPartition | ForEach-Object {
                $totalMB = 0
                $freeMB  = 0
                try { $totalMB = [double]$_.TotalSize } catch { }
                try { $freeMB = [double]$_.FreeSpace } catch { }
                $dp = Get-MSClusterProps -Object $_ -Names @('FileSystem', 'SerialNumber', 'PartitionNumber', 'MountPoints')
                [PSCustomObject]@{
                    Path        = [string]$_.Path
                    VolumeLabel = [string]$_.VolumeLabel
                    FileSystem  = if ($dp.Contains('FileSystem')) { $dp['FileSystem'] } else { $null }
                    MountPoints = if ($dp.Contains('MountPoints')) { $dp['MountPoints'] } else { $null }
                    TotalMB     = $totalMB
                    FreeMB      = $freeMB
                    PercentFree = if ($totalMB -gt 0) { [Math]::Round(($freeMB / $totalMB) * 100, 1) } else { $null }
                }
            })
        }
        catch {
            Write-Verbose "MSCluster_DiskPartition unavailable: $($_.Exception.Message)"
        }

        # --- Resources, grouped by owning resource group ---
        Write-Host "    Reading resources ..." -ForegroundColor DarkGray
        $resources = @()
        try {
            $resources = @(Get-MSClusterInstance -Conn $conn -Class MSCluster_Resource)
        }
        catch {
            Write-Warning "Could not enumerate cluster resources: $($_.Exception.Message)"
            if ($ctx.Options) { $ctx.Options['RequiredInventoryError'] = "Could not enumerate cluster resources: $($_.Exception.Message)" }
        }

        $groupData = [ordered]@{}
        foreach ($res in $resources) {
            $grp = [string]$res.OwnerGroup
            if (-not $grp) { continue }
            if (-not $groupData.Contains($grp)) {
                $groupData[$grp] = [ordered]@{
                    GroupName    = $grp
                    Kind         = 'Other'
                    NetworkNames = [System.Collections.Generic.List[string]]::new()
                    VirtualIPs   = [System.Collections.Generic.List[string]]::new()
                    OnlineIPs    = [System.Collections.Generic.List[string]]::new()
                    SqlInstances = [System.Collections.Generic.List[string]]::new()
                    Services     = [System.Collections.Generic.List[object]]::new()
                    AGNames      = [System.Collections.Generic.List[string]]::new()
                    Resources    = [System.Collections.Generic.List[object]]::new()
                    OwnerNode    = [string]$res.OwnerNode
                }
            }
            $g       = $groupData[$grp]
            $resType = [string]$res.Type
            $resName = [string]$res.Name

            $rp = Get-MSClusterProps -Object $res -Names @(
                'RestartAction', 'RestartThreshold', 'RestartPeriod', 'RestartDelay',
                'IsAlivePollInterval', 'LooksAlivePollInterval', 'PendingTimeout', 'DeadlockTimeout',
                'PersistentState', 'SeparateMonitor', 'CoreResource', 'Description',
                'StatusInformation', 'LastOperationStatusCode', 'ResourceSpecificStatus'
            )

            $g.Resources.Add([PSCustomObject]@{
                Name       = $resName
                Type       = $resType
                State      = ConvertTo-MSClusterStateText -Map $resourceStateMap -Value $res.State
                OwnerNode  = [string]$res.OwnerNode
                Policy     = ConvertTo-MSClusterSummary -Map $rp -Order @('RestartAction', 'RestartThreshold', 'RestartPeriod', 'IsAlivePollInterval', 'LooksAlivePollInterval')
                CoreRes    = if ($rp.Contains('CoreResource')) { $rp['CoreResource'] } else { $null }
                StatusInfo = if ($rp.Contains('StatusInformation')) { $rp['StatusInformation'] } else { $null }
            })

            if ($resType -like '*IP Address*') {
                $addr = Get-MSClusterPrivateProp -Resource $res -PropertyName 'Address'
                if (-not $addr -and $ctx.Options) {
                    $ctx.Options['RequiredInventoryError'] = "Could not read the address of cluster resource '$resName'."
                }
                if ($addr -and -not $g.VirtualIPs.Contains($addr)) { $g.VirtualIPs.Add($addr) }
                # A multi-subnet role carries one IP per subnet but only the one for
                # the owning node's subnet is online, so that is the address to monitor.
                if ($addr -and ([int]$res.State) -eq 2 -and -not $g.OnlineIPs.Contains($addr)) {
                    $g.OnlineIPs.Add($addr)
                }
            }
            elseif ($resType -like '*Network Name*') {
                $nn = Get-MSClusterPrivateProp -Resource $res -PropertyName 'DnsName'
                if (-not $nn) { $nn = Get-MSClusterPrivateProp -Resource $res -PropertyName 'Name' }
                if (-not $nn) { $nn = $resName }
                if ($nn -and -not $g.NetworkNames.Contains($nn)) { $g.NetworkNames.Add($nn) }
                if ($resName -eq 'Cluster Name') { $g.Kind = 'ClusterCore' }
            }
            elseif ($resType -eq 'SQL Server') {
                $inst = Get-MSClusterPrivateProp -Resource $res -PropertyName 'InstanceName'
                $vs   = Get-MSClusterPrivateProp -Resource $res -PropertyName 'VirtualServerName'
                if (-not $inst -and $ctx.Options) {
                    $ctx.Options['RequiredInventoryError'] = "Could not read the SQL instance name of cluster resource '$resName'."
                }
                if (-not $inst) { $inst = 'MSSQLSERVER' }
                if (-not $g.SqlInstances.Contains($inst)) { $g.SqlInstances.Add($inst) }
                if ($vs -and -not $g.NetworkNames.Contains($vs)) { $g.NetworkNames.Add($vs) }
                $g.Kind = 'SqlFci'
            }
            elseif ($resType -like '*Generic Service*') {
                $serviceName = Get-MSClusterPrivateProp -Resource $res -PropertyName 'ServiceName'
                if (-not $serviceName -and $ctx.Options) {
                    $ctx.Options['RequiredInventoryError'] = "Could not read the service name of cluster resource '$resName'."
                }
                $serviceExists = @($g.Services | Where-Object { $_.Name -eq $serviceName }).Count -gt 0
                if ($serviceName -and -not $serviceExists) {
                    $serviceDisplayName = Get-MSClusterPrivateProp -Resource $res -PropertyName 'ServiceDisplayName'
                    if (-not $serviceDisplayName) { $serviceDisplayName = $resName }
                    $g.Services.Add([PSCustomObject]@{
                        Name        = $serviceName
                        DisplayName = $serviceDisplayName
                    })
                }
            }
            elseif ($resType -like '*Availability Group*') {
                if ($resName -and -not $g.AGNames.Contains($resName)) { $g.AGNames.Add($resName) }
                if ($g.Kind -ne 'SqlFci') { $g.Kind = 'SqlAvailabilityGroup' }
            }
        }

        # --- Resource group states and failover policy ---
        Write-Host "    Reading resource groups and failover policy ..." -ForegroundColor DarkGray
        $groupStates = @{}
        try {
            foreach ($rg in @(Get-MSClusterInstance -Conn $conn -Class MSCluster_ResourceGroup)) {
                $rgName = [string]$rg.Name
                $gp = Get-MSClusterProps -Object $rg -Names @(
                    'AutoFailbackType', 'FailbackWindowStart', 'FailbackWindowEnd',
                    'FailoverPeriod', 'FailoverThreshold', 'Priority', 'PersistentState',
                    'AntiAffinityClassNames', 'ColdStartSetting', 'GroupType', 'IsCoreGroup',
                    'DefaultOwner', 'Description', 'StatusInformation'
                )

                $groupStates[$rgName] = @{
                    State          = ConvertTo-MSClusterStateText -Map $groupStateMap -Value $rg.State
                    OwnerNode      = [string]$rg.OwnerNode
                    FailoverPolicy = ConvertTo-MSClusterSummary -Map $gp -Order @('AutoFailbackType', 'FailoverThreshold', 'FailoverPeriod', 'Priority')
                    AntiAffinity   = if ($gp.Contains('AntiAffinityClassNames')) { $gp['AntiAffinityClassNames'] } else { $null }
                    GroupType      = if ($gp.Contains('GroupType')) { $gp['GroupType'] } else { $null }
                    Preferred      = @(Get-MSClusterAssociatedNode -Conn $conn -SourceClass 'MSCluster_ResourceGroup' -SourceName $rgName)
                }
            }
        }
        catch {
            Write-Verbose "Could not enumerate MSCluster_ResourceGroup: $($_.Exception.Message)"
            if ($ctx.Options) { $ctx.Options['RequiredInventoryError'] = "Could not enumerate cluster resource groups: $($_.Exception.Message)" }
        }

        $roles = @()
        foreach ($grpName in $groupData.Keys) {
            $g = $groupData[$grpName]
            $stateInfo = if ($groupStates.ContainsKey($grpName)) { $groupStates[$grpName] } else { $null }
            $ipv4 = @($g.VirtualIPs | Where-Object { $_ -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$' })
            $ipv4Online = @($g.OnlineIPs | Where-Object { $_ -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$' })
            $primary = if ($ipv4Online.Count -gt 0) { $ipv4Online[0] } elseif ($ipv4.Count -gt 0) { $ipv4[0] } else { $null }

            $roles += [PSCustomObject]@{
                GroupName    = $g.GroupName
                Kind         = $g.Kind
                VirtualName  = if ($g.NetworkNames.Count -gt 0) { $g.NetworkNames[0] } else { $null }
                NetworkNames = @($g.NetworkNames)
                VirtualIPs   = @($g.VirtualIPs)
                OnlineIPs    = @($g.OnlineIPs)
                PrimaryIP    = $primary
                SqlInstances = @($g.SqlInstances)
                Services     = @($g.Services)
                AGNames      = @($g.AGNames)
                Resources    = @($g.Resources)
                State        = if ($stateInfo) { $stateInfo.State } else { 'Unknown' }
                OwnerNode    = if ($stateInfo -and $stateInfo.OwnerNode) { $stateInfo.OwnerNode } else { $g.OwnerNode }
                FailoverPolicy = if ($stateInfo) { $stateInfo.FailoverPolicy } else { $null }
                AntiAffinity   = if ($stateInfo) { $stateInfo.AntiAffinity } else { $null }
                GroupType      = if ($stateInfo) { $stateInfo.GroupType } else { $null }
                PreferredOwners = if ($stateInfo) { @($stateInfo.Preferred) } else { @() }
            }
        }

        Write-Host "    Cluster '$clusterName' (via $seedTarget): $($nodeNames.Count) node(s), $($roles.Count) role(s), $($resources.Count) resource(s), $($csvVolumes.Count) CSV(s), $($clusterNetworks.Count) network(s), $($clusterDisks.Count) disk(s), $($resourceTypes.Count) resource type(s)" -ForegroundColor Gray

        # ================================================================
        # Phase 1b: Quorum model and current health
        # ================================================================
        # A witness resource lives in the core cluster group. Its presence and the
        # sum of node vote weights decide whether the cluster survives a node loss.
        $witnessResources = @($resources | Where-Object { [string]$_.Type -like '*Witness*' })
        $witnessType  = if ($witnessResources.Count -gt 0) { [string]$witnessResources[0].Type } else { $null }
        $witnessState = if ($witnessResources.Count -gt 0) {
            ConvertTo-MSClusterStateText -Map $resourceStateMap -Value $witnessResources[0].State
        } else { $null }

        # NodeWeight is absent on older builds; a missing weight means the node votes.
        $totalVotes = 0
        $nodeWeights = @{}
        foreach ($n in $nodes) {
            $w = $null
            try { $w = $n.NodeWeight } catch { }
            $weight = if ($null -eq $w) { 1 } else { [int]$w }
            $nodeWeights[[string]$n.Name] = $weight
            $totalVotes += $weight
        }
        $witnessVotes = if ($witnessResources.Count -gt 0) { 1 } else { 0 }
        $quorumVotes  = $totalVotes + $witnessVotes

        if ($witnessResources.Count -eq 0 -and ($totalVotes % 2) -eq 0 -and $totalVotes -gt 0) {
            Write-Warning "Cluster '$clusterName' has $totalVotes voting node(s) and no witness resource. An even vote count without a witness cannot survive the loss of half the nodes."
        }
        elseif ($witnessState -and $witnessState -ne 'Online') {
            Write-Warning "Cluster '$clusterName' witness ($witnessType) is '$witnessState'. Quorum is degraded."
        }

        # --- Current health: anything not in its normal state is worth saying out loud ---
        $unhealthyNodes = @($nodes | Where-Object {
            (ConvertTo-MSClusterStateText -Map $nodeStateMap -Value $_.State) -ne 'Up'
        } | ForEach-Object {
            "$($_.Name) ($(ConvertTo-MSClusterStateText -Map $nodeStateMap -Value $_.State))"
        })
        if ($unhealthyNodes.Count -gt 0) {
            Write-Warning "Cluster '$clusterName' node(s) not Up: $($unhealthyNodes -join ', ')"
        }

        $drainingNodes = @($nodeDetail.Keys | Where-Object {
            $ds = $nodeDetail[$_].DrainStatus
            $ds -and $ds -ne '0' -and $ds -ne 'NotInitiated'
        } | ForEach-Object { "$_ ($($nodeDetail[$_].DrainStatus))" })
        if ($drainingNodes.Count -gt 0) {
            Write-Warning "Cluster '$clusterName' node(s) draining or drained: $($drainingNodes -join ', ')"
        }

        $unhealthyRoles = @($roles | Where-Object { $_.State -ne 'Online' } |
            ForEach-Object { "$($_.GroupName) ($($_.State))" })
        if ($unhealthyRoles.Count -gt 0) {
            Write-Warning "Cluster '$clusterName' role(s) not Online: $($unhealthyRoles -join ', ')"
        }

        $lowDisks = @($clusterDisks | Where-Object { $null -ne $_.PercentFree -and $_.PercentFree -lt 10 } |
            ForEach-Object { "$($_.Path) $($_.PercentFree)% free" })
        if ($lowDisks.Count -gt 0) {
            Write-Warning "Cluster '$clusterName' disk(s) below 10% free: $($lowDisks -join ', ')"
        }

        # ================================================================
        # Phase 2 + 2.5: Discover cluster perf counter classes, then keep
        # only the properties that actually return numeric data.
        # ================================================================
        # Counters are enumerated per node because roles installed on one node
        # (S2D, CSV, SQL) add classes the other nodes may not have.
        $nodeCounters = @{}   # nodeName -> @( @{ Class; Property; Instances } )
        $nodeVmmsServices = @{}   # nodeName -> Windows VMMS service, when Hyper-V roles exist
        $hasHyperVResources = @($resources | Where-Object { [string]$_.Type -like '*Virtual Machine*' }).Count -gt 0

        $skipNodePerfMonitors = $false
        $counterClassFilter = @()
        if ($ctx.Options) {
            $skipNodePerfMonitors = [bool]$ctx.Options['SkipNodePerfMonitors']
            $counterClassFilter = @($ctx.Options['CounterClass'] | Where-Object { $_ })
        }

        $nodeIndex = 0
        foreach ($nodeName in $nodeNames) {
            $nodeIndex++
            $probeTarget = if ($nodeIPs.ContainsKey($nodeName)) { $nodeIPs[$nodeName] } else { $nodeName }
            $cimvSplat = $null
            try { $cimvSplat = New-MSClusterWmiSplat -Target $probeTarget -Cred $cred -Namespace 'root\cimv2' }
            catch { continue }

            if ($hasHyperVResources) {
                try {
                    $vmms = Get-WmiObject -Class Win32_Service -Filter "Name='vmms'" @cimvSplat | Select-Object -First 1
                    if ($vmms) {
                        $nodeVmmsServices[$nodeName] = [PSCustomObject]@{
                            Name        = [string]$vmms.Name
                            DisplayName = [string]$vmms.DisplayName
                        }
                    }
                }
                catch {
                    Write-Verbose "Could not check Hyper-V VMMS on ${nodeName}: $($_.Exception.Message)"
                }
            }

            if ($skipNodePerfMonitors) { continue }
            $nodeSw = [System.Diagnostics.Stopwatch]::StartNew()
            Write-Host "    [$nodeIndex/$($nodeNames.Count)] ${nodeName} ($probeTarget): listing cluster performance classes ..." -ForegroundColor DarkGray
            Write-Progress -Activity 'MS Cluster discovery' -Status "Listing performance classes on $nodeName" -PercentComplete 0

            $classNames = @()
            try {
                $classNames = @(Get-WmiObject -List @cimvSplat |
                    Where-Object { $_.Name -like 'Win32_PerfFormattedData_*' -and $_.Name -like '*Clus*' } |
                    ForEach-Object { $_.Name } | Sort-Object)
            }
            catch {
                Write-Warning "    Could not enumerate performance classes on ${nodeName}: $($_.Exception.Message)"
                continue
            }

            if ($counterClassFilter.Count -gt 0) {
                $classNames = @($classNames | Where-Object {
                    $candidateClass = $_
                    foreach ($pattern in $counterClassFilter) {
                        if ($candidateClass -like $pattern) { return $true }
                    }
                    return $false
                })
            }

            if ($classNames.Count -eq 0) {
                Write-Host "    ${nodeName}: no cluster performance counter classes found." -ForegroundColor DarkYellow
                continue
            }

            Write-Host "        $($classNames.Count) class(es) found, validating which return data ..." -ForegroundColor DarkGray
            $validated = [System.Collections.Generic.List[object]]::new()
            $classIndex = 0

            foreach ($className in $classNames) {
                $classIndex++
                $pct = [Math]::Round(($classIndex / $classNames.Count) * 100)
                Write-Progress -Activity 'MS Cluster discovery' `
                    -Status "${nodeName}: validating counters [$classIndex/$($classNames.Count)]" `
                    -CurrentOperation $className -PercentComplete $pct

                $rows = @()
                try {
                    $rows = @(Get-WmiObject -Query "Select * from $className" @cimvSplat)
                }
                catch {
                    Write-Verbose "    $className unavailable on ${nodeName}: $($_.Exception.Message)"
                    continue
                }
                if ($rows.Count -eq 0) { continue }

                # Instance names, when the class is instanced
                $instances = @()
                foreach ($row in $rows) {
                    $iname = $null
                    try { $iname = [string]$row.Name } catch { }
                    if ($iname -and $instances -notcontains $iname) { $instances += $iname }
                }

                # Keep only properties that exist and hold a numeric value somewhere.
                # ManagementObject.Properties does not enumerate through the PS adapter,
                # so read the member list off PSObject instead.
                $goodProps = @()
                $candidateNames = @($rows[0].PSObject.Properties |
                    Where-Object { $_.MemberType -eq 'Property' } |
                    ForEach-Object { $_.Name })

                foreach ($pName in $candidateNames) {
                    if ($pName -like '__*') { continue }
                    if ($skipProperties -contains $pName) { continue }

                    $hasNumeric = $false
                    foreach ($row in $rows) {
                        $val = $row.$pName
                        if ($null -eq $val) { continue }
                        $parsed = 0.0
                        if ([double]::TryParse([string]$val, [ref]$parsed)) { $hasNumeric = $true; break }
                    }
                    if ($hasNumeric) { $goodProps += $pName }
                }

                foreach ($gp in $goodProps) {
                    $validated.Add([PSCustomObject]@{
                        Class     = $className
                        Property  = $gp
                        Instances = $instances
                    })
                }
            }

            $nodeCounters[$nodeName] = @($validated)
            $nodeSw.Stop()
            Write-Host "        ${nodeName}: $($classNames.Count) class(es), $($validated.Count) validated counter(s) in $([Math]::Round($nodeSw.Elapsed.TotalSeconds, 1))s" -ForegroundColor Gray
        }
        Write-Progress -Activity 'MS Cluster discovery' -Completed

        # ================================================================
        # Phase 3: Build the monitor plan
        # ================================================================
        $roleSummary = @($roles | Where-Object { $_.VirtualName } | ForEach-Object { $_.VirtualName }) -join ','
        $csvSummary  = @($csvVolumes | ForEach-Object {
            $flags = @()
            if ($_.RedirectedAccess -eq 'True' -or $_.RedirectedAccess -eq '1') { $flags += 'redirected' }
            if ($_.MaintenanceMode -eq 'True' -or $_.MaintenanceMode -eq '1') { $flags += 'maintenance' }
            if ($flags.Count -gt 0) { "$($_.Name) [$($flags -join '/')]" } else { $_.Name }
        }) -join ','
        $netSummary  = @($clusterNetworks | ForEach-Object {
            $bits = @($_.Name)
            if ($_.Address) { $bits += "$($_.Address)" }
            $bits += $_.RoleText
            "$($bits -join ' ')"
        }) -join ','
        $diskSummary = @($clusterDisks | ForEach-Object {
            if ($null -ne $_.PercentFree) { "$($_.Path) $($_.PercentFree)% free" } else { $_.Path }
        }) -join ','
        $resTypeSummary = @($resourceTypes) -join ','
        $availDiskSummary = @($availableDisks) -join ','

        # Every role, including the ones with no virtual IP (VM roles, storage
        # groups). Those never become their own device, so this is the only place
        # they show up.
        $allRolesSummary = @($roles | ForEach-Object {
            $vip = if ($_.PrimaryIP) { $_.PrimaryIP } else { 'no-VIP' }
            "$($_.GroupName)|$($_.Kind)|$($_.State)|$($_.OwnerNode)|$vip"
        }) -join ';'

        $vipRoleCount = @($roles | Where-Object { $_.PrimaryIP }).Count
        Write-Host "    Roles: $($roles.Count) total, $vipRoleCount with a virtual IP (own device), $($roles.Count - $vipRoleCount) without (live on their owner node)" -ForegroundColor Gray

        # Cluster-wide facts stamped on every device in the cluster, so a node and
        # a role VIP both identify the cluster they belong to.
        $clusterAttrs = @{
            'MSCluster.ClusterName' = "$clusterName"
            'MSCluster.Nodes'       = "$($nodeNames -join ',')"
            'MSCluster.NodeCount'   = "$($nodes.Count)"
            'MSCluster.RoleCount'   = "$($roles.Count)"
            'MSCluster.QuorumVotes' = "$quorumVotes"
            'MSCluster.WitnessType' = "$(if ($witnessType) { $witnessType } else { 'None' })"
        }
        if ($quorumType)             { $clusterAttrs['MSCluster.QuorumType'] = "$quorumType" }
        if ($quorumPath)             { $clusterAttrs['MSCluster.QuorumPath'] = "$quorumPath" }
        if ($witnessState)           { $clusterAttrs['MSCluster.WitnessState'] = "$witnessState" }
        if ($clusterFunctionalLevel) { $clusterAttrs['MSCluster.FunctionalLevel'] = "$clusterFunctionalLevel" }
        if ($clusterFqdn)            { $clusterAttrs['MSCluster.Fqdn'] = "$clusterFqdn" }
        if ($csvSummary)             { $clusterAttrs['MSCluster.SharedVolumes'] = "$csvSummary" }
        if ($netSummary)             { $clusterAttrs['MSCluster.Networks'] = "$netSummary" }
        if ($diskSummary)            { $clusterAttrs['MSCluster.ClusterDisks'] = "$diskSummary" }
        if ($resTypeSummary)         { $clusterAttrs['MSCluster.ResourceTypes'] = "$resTypeSummary" }
        if ($availDiskSummary)       { $clusterAttrs['MSCluster.AvailableDisks'] = "$availDiskSummary" }
        if ($heartbeatSummary)       { $clusterAttrs['MSCluster.HeartbeatTuning'] = "$heartbeatSummary" }
        if ($allRolesSummary)        { $clusterAttrs['MSCluster.AllRoles'] = "$allRolesSummary" }
        if ($clusterCfg.Contains('DynamicQuorumEnable')) { $clusterAttrs['MSCluster.DynamicQuorum'] = "$($clusterCfg['DynamicQuorumEnable'])" }
        if ($clusterCfg.Contains('S2DEnabled'))          { $clusterAttrs['MSCluster.S2DEnabled'] = "$($clusterCfg['S2DEnabled'])" }
        if ($clusterCfg.Contains('SharedVolumesRoot'))   { $clusterAttrs['MSCluster.SharedVolumesRoot'] = "$($clusterCfg['SharedVolumesRoot'])" }

        # --- NODE devices: node-local resources ---
        foreach ($node in $nodes) {
            $nodeName  = [string]$node.Name
            $nodeIP    = if ($nodeIPs.ContainsKey($nodeName)) { $nodeIPs[$nodeName] } else { $null }
            $nodeState = ConvertTo-MSClusterStateText -Map $nodeStateMap -Value $node.State

            $nodeAttrs = @{}
            foreach ($ak in $clusterAttrs.Keys) { $nodeAttrs[$ak] = $clusterAttrs[$ak] }
            $nodeAttrs['MSCluster.DeviceType'] = 'Node'
            $nodeAttrs['MSCluster.NodeName']   = "$nodeName"
            $nodeAttrs['MSCluster.NodeState']  = "$nodeState"
            $nodeAttrs['MSCluster.Roles']      = "$roleSummary"
            $nodeAttrs['MSCluster.NodeVote']   = "$(if ($nodeWeights.ContainsKey($nodeName)) { $nodeWeights[$nodeName] } else { 1 })"
            if ($nodeIP)                 { $nodeAttrs['MSCluster.NodeIP'] = "$nodeIP" }

            $nd = $null
            if ($nodeDetail.ContainsKey($nodeName)) { $nd = $nodeDetail[$nodeName] }
            if ($nd) {
                if ($nd.Build)       { $nodeAttrs['MSCluster.NodeBuild'] = "$($nd.Build)" }
                if ($nd.DrainStatus) { $nodeAttrs['MSCluster.NodeDrainStatus'] = "$($nd.DrainStatus)" }
                if ($nd.Status)      { $nodeAttrs['MSCluster.NodeStatusInfo'] = "$($nd.Status)" }
            }

            $nodeTags = @('mscluster', 'node', $nodeName, $clusterName)

            # Cluster Service is the node's own participation in the cluster.
            $items += New-DiscoveredItem `
                -Name 'MSCluster - Cluster Service' `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'Service' `
                -MonitorParams @{
                    ServiceDisplayName  = 'Cluster Service'
                    ServiceInternalName = 'ClusSvc'
                    ServiceUseSNMP      = 'false'
                    Description         = "Cluster Service (ClusSvc) on node $nodeName"
                } `
                -UniqueKey "mscluster:${clusterName}:node:${nodeName}:svc:clussvc" `
                -Attributes $nodeAttrs `
                -Tags $nodeTags

            if ($nodeVmmsServices.ContainsKey($nodeName)) {
                $vmms = $nodeVmmsServices[$nodeName]
                $vmmsDisplayName = if ($vmms.DisplayName) { $vmms.DisplayName } else { 'Hyper-V Virtual Machine Management' }
                $items += New-DiscoveredItem `
                    -Name 'MSCluster - Hyper-V Virtual Machine Management Service' `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'Service' `
                    -MonitorParams @{
                        ServiceDisplayName  = $vmmsDisplayName
                        ServiceInternalName = 'vmms'
                        ServiceUseSNMP      = 'false'
                        Description         = "$vmmsDisplayName (vmms) on node $nodeName"
                    } `
                    -UniqueKey "mscluster:${clusterName}:node:${nodeName}:svc:vmms" `
                    -Attributes $nodeAttrs `
                    -Tags $nodeTags
            }

            # Validated cluster performance counters for this node
            $counters = @()
            if ($nodeCounters.ContainsKey($nodeName)) { $counters = @($nodeCounters[$nodeName]) }

            foreach ($ctr in $counters) {
                # Trim the Win32_PerfFormattedData_<provider>_ prefix for readable names
                $objectLabel = $ctr.Class
                if ($objectLabel -match '^Win32_PerfFormattedData_[^_]+_(.+)$') { $objectLabel = $Matches[1] }

                $instanceList = @($ctr.Instances)
                if ($instanceList.Count -eq 0) { $instanceList = @('') }

                foreach ($inst in $instanceList) {
                    $instLabel = if ($inst) { " ($inst)" } else { '' }
                    $instKey   = if ($inst) { $inst } else { 'default' }

                    $items += New-DiscoveredItem `
                        -Name "MSCluster - $objectLabel - $($ctr.Property)$instLabel" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'WmiFormatted' `
                        -MonitorParams @{
                            WmiFormattedRelativePath = $ctr.Class
                            WmiFormattedPropertyName = $ctr.Property
                            WmiFormattedDisplayname  = "$objectLabel \ $($ctr.Property)$instLabel"
                            WmiFormattedInstanceName = "$inst"
                            WmiFormattedTimeout      = 10
                            Description              = "$objectLabel $($ctr.Property)$instLabel on node $nodeName"
                        } `
                        -UniqueKey "mscluster:${clusterName}:node:${nodeName}:perf:$($ctr.Class):$($ctr.Property):${instKey}" `
                        -Attributes $nodeAttrs `
                        -Tags $nodeTags
                }
            }
        }

        # --- ROLE devices: the shared resource is the role's availability ---
        foreach ($role in $roles) {
            if (-not $role.PrimaryIP) { continue }

            $roleName = if ($role.VirtualName) { $role.VirtualName } else { $role.GroupName }

            $roleAttrs = @{}
            foreach ($ak in $clusterAttrs.Keys) { $roleAttrs[$ak] = $clusterAttrs[$ak] }
            $roleAttrs['MSCluster.DeviceType']    = 'Role'
            $roleAttrs['MSCluster.RoleKind']      = "$($role.Kind)"
            $roleAttrs['MSCluster.ResourceGroup'] = "$($role.GroupName)"
            $roleAttrs['MSCluster.VirtualName']   = "$roleName"
            $roleAttrs['MSCluster.VirtualIP']     = "$($role.VirtualIPs -join ',')"
            $roleAttrs['MSCluster.PrimaryIP']     = "$($role.PrimaryIP)"
            $roleAttrs['MSCluster.RoleState']     = "$($role.State)"
            $roleAttrs['MSCluster.OwnerNode']     = "$($role.OwnerNode)"
            if ($role.OnlineIPs -and $role.OnlineIPs.Count -gt 0) {
                $roleAttrs['MSCluster.OnlineVirtualIP'] = "$($role.OnlineIPs -join ',')"
            }
            if ($role.SqlInstances.Count -gt 0) {
                $roleAttrs['MSCluster.SqlInstance'] = "$($role.SqlInstances -join ',')"
            }
            if ($role.AGNames.Count -gt 0) {
                $roleAttrs['MSCluster.AvailabilityGroup'] = "$($role.AGNames -join ',')"
            }
            if ($role.FailoverPolicy)  { $roleAttrs['MSCluster.FailoverPolicy'] = "$($role.FailoverPolicy)" }
            if ($role.AntiAffinity)    { $roleAttrs['MSCluster.AntiAffinity'] = "$($role.AntiAffinity)" }
            if ($role.GroupType)       { $roleAttrs['MSCluster.GroupType'] = "$($role.GroupType)" }
            if ($role.PreferredOwners -and $role.PreferredOwners.Count -gt 0) {
                $roleAttrs['MSCluster.PreferredOwners'] = "$($role.PreferredOwners -join ',')"
            }
            if ($role.Resources.Count -gt 0) {
                $roleAttrs['MSCluster.Resources'] = "$(@($role.Resources | ForEach-Object { $_.Name }) -join ',')"
                $roleAttrs['MSCluster.ResourceTypesInUse'] = "$(@($role.Resources | ForEach-Object { $_.Type } | Sort-Object -Unique) -join ',')"

                $policyDetail = @($role.Resources | Where-Object { $_.Policy } |
                    ForEach-Object { "$($_.Name): $($_.Policy)" })
                if ($policyDetail.Count -gt 0) {
                    $roleAttrs['MSCluster.ResourcePolicy'] = "$($policyDetail -join ' | ')"
                }

                $badResources = @($role.Resources | Where-Object { $_.State -ne 'Online' } |
                    ForEach-Object { "$($_.Name) ($($_.State))" })
                if ($badResources.Count -gt 0) {
                    $roleAttrs['MSCluster.UnhealthyResources'] = "$($badResources -join ',')"
                    Write-Warning "Role '$($role.GroupName)' has resource(s) not Online: $($badResources -join ', ')"
                }
            }

            $roleTags = @('mscluster', 'role', $role.Kind, $roleName, $clusterName)

            foreach ($service in @($role.Services)) {
                $serviceName = [string]$service.Name
                if (-not $serviceName) { continue }
                $serviceDisplayName = if ($service.DisplayName) { [string]$service.DisplayName } else { $serviceName }
                $items += New-DiscoveredItem `
                    -Name "MSCluster - Clustered Service - $serviceDisplayName ($serviceName)" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'Service' `
                    -MonitorParams @{
                        ServiceDisplayName  = $serviceDisplayName
                        ServiceInternalName = $serviceName
                        ServiceUseSNMP      = 'false'
                        Description         = "$serviceDisplayName ($serviceName) for clustered role $roleName"
                    } `
                    -UniqueKey "mscluster:${clusterName}:role:$($role.GroupName):svc:$serviceName" `
                    -Attributes $roleAttrs `
                    -Tags $roleTags
            }

            # SQL services are shared resources of the role. Poll them through the
            # role name so the service checks follow the active cluster owner.
            foreach ($instanceName in @($role.SqlInstances | Select-Object -Unique)) {
                $sqlServiceName = if ($instanceName -eq 'MSSQLSERVER') { 'MSSQLSERVER' } else { "MSSQL`$$instanceName" }
                $displaySuffix = if ($instanceName -eq 'MSSQLSERVER') { '' } else { " ($instanceName)" }

                $items += New-DiscoveredItem `
                    -Name "MSCluster - SQL Server Service$displaySuffix" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'Service' `
                    -MonitorParams @{
                        ServiceDisplayName  = "SQL Server$displaySuffix"
                        ServiceInternalName = $sqlServiceName
                        ServiceUseSNMP      = 'false'
                        Description         = "SQL Server service for clustered role $roleName"
                    } `
                    -UniqueKey "mscluster:${clusterName}:role:$($role.GroupName):sql:${instanceName}:service" `
                    -Attributes $roleAttrs `
                    -Tags $roleTags

                $agentServiceName = if ($instanceName -eq 'MSSQLSERVER') { 'SQLSERVERAGENT' } else { "SQLAgent`$$instanceName" }
                $items += New-DiscoveredItem `
                    -Name "MSCluster - SQL Server Agent Service$displaySuffix" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'Service' `
                    -MonitorParams @{
                        ServiceDisplayName  = "SQL Server Agent$displaySuffix"
                        ServiceInternalName = $agentServiceName
                        ServiceUseSNMP      = 'false'
                        Description         = "SQL Server Agent service for clustered role $roleName"
                    } `
                    -UniqueKey "mscluster:${clusterName}:role:$($role.GroupName):sql:${instanceName}:agent" `
                    -Attributes $roleAttrs `
                    -Tags $roleTags
            }

            $items += New-DiscoveredItem `
                -Name 'MSCluster - Role Availability' `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'Ping' `
                -MonitorParams @{
                    PingPayloadSize = 32
                    Timeout         = 5
                    Retries         = 2
                    Description     = 'Availability of a clustered role virtual IP'
                } `
                -UniqueKey "mscluster:${clusterName}:role:$($role.GroupName):ping" `
                -Attributes $roleAttrs `
                -Tags $roleTags
        }

        Write-Host "    Plan: $(@($items | Where-Object { $_.ItemType -eq 'ActiveMonitor' }).Count) active, $(@($items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' }).Count) performance item(s)" -ForegroundColor Gray

        if ($conn -and $conn.Session) { Remove-CimSession $conn.Session -ErrorAction SilentlyContinue }

        return $items
    }

# ============================================================================
# Dashboard
# ============================================================================

function Export-MSClusterDashboardHtml {
    <#
    .SYNOPSIS
        Renders the MS Failover Cluster discovery inventory as an HTML dashboard.
    .DESCRIPTION
        Thin wrapper over Export-DynamicDashboardHtml so the cluster inventory picks
        up the standard Bootstrap Table dashboard with search, sorting and exports.
    .PARAMETER DashboardData
        Flattened inventory rows produced by Setup-MSCluster-Discovery.ps1.
    .PARAMETER OutputPath
        Destination .html path.
    .PARAMETER ReportTitle
        Dashboard heading.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]$DashboardData,
        [Parameter(Mandatory = $true)][string]$OutputPath,
        [string]$ReportTitle = 'Microsoft Failover Cluster Inventory'
    )

    if (-not (Get-Command -Name 'Export-DynamicDashboardHtml' -ErrorAction SilentlyContinue)) {
        throw "Export-DynamicDashboardHtml is not loaded. Dot-source helpers/reports/Export-DynamicDashboardHtml.ps1 first."
    }

    Export-DynamicDashboardHtml -Data $DashboardData `
        -OutputPath $OutputPath `
        -ReportTitle $ReportTitle `
        -CardField @('Cluster', 'Kind') `
        -ExportPrefix 'MSCluster'

    return $OutputPath
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCnqX4j5WCnwSEQ
# Sd8j42lY21sI1dfVdL6snmMMhy0nRKCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCCR
# hV/bkdY5k0m3wUmscLOLj3kGZo+klZMryReopBhCzzANBgkqhkiG9w0BAQEFAASC
# AgDgNhjlqWkWbYZ+VFuh1iojlbIxKqtBCTt7c2/IARkIbh9IPSanD1mjLsdCpAhA
# C3SNMefjr82L/Opp3gy+cvFKc/jB24NCy1Kc5ON/v8NJsWN+ubqUC0CA3cZx+N9o
# sT4oifPXx+ceYagm6i8oCp7uY7km0IoUwTj2CRX7FTaMbM2r6leu2rck6mF8T7A8
# /ze1pJGRRl/OghvwWPhnc/wdhozeJnEsql5JtEv78WSyf00CNz06ZoAzbnp4s9qt
# oGffQdbqT7T0lQuIDrb1BBf3VdqH4nx5G2jKowNl+AivwYE31KlgOlIfsyaldTJf
# 2+V+j68K2VkPsnsAIA9OGm/hUJsYChO5CxZIauFL4qLoFmt7M5ZFvbRMupFiErtU
# lnc+JQwKDiuskeZzg5vjMyiXPOSo428hE7dWsuW/OdKtrc4VprXdqBbkUOlZ6+ID
# vXXZDInydimC7FehlK/Zk322u6l6nE7i7UXRhZm5gwR8KszhUxwyvDjR9+048lqK
# r1r65fMWJauVe4FRXE8C+hcEwNtI87qRBXf1Sd6TCtHW/aSzDMbR35sDyDrtPFGo
# iahXdJDDvuhgNyTF7AswD8X2Oq5JfTU04XCuTWXScON2TR2Fo7q1d7uF9DMYbjUv
# BhyFmAjYJvNkZzj5cSftXH5TRRKn6oWtT28U7NYXMI4cIqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjExMjIyMjMzNTNaMC8GCSqGSIb3DQEJBDEiBCBsbkSZkJ2f
# om8GdD8iIZUuODXbpFFMXqLpO8mIIVJk3jANBgkqhkiG9w0BAQEFAASCAgBb68Yu
# S7LTbR78e4LP2a7dnBQud0nXwI8Ryb29fSl2oveowUL6zza9DW3WHwXZTnKCc+Vl
# Z97qBIYq/iuxY0qABONnGsuNS4+GhEXDGDeePddAkmgpXQYclwKQN9VWcN3g9QkI
# nxUMr7dt+/n3Oosn5p11GzvaLLgBT59gtznB3x9kEj6VzVR79DU/W8gIlomaO6ny
# nJB3UUx2G/MLexjmn2Yx8PkwwigVqG4SEAXVTpZBdEkuIK9bD7bNpCkvfS5I++jw
# oEY25ZPLZwu73LJuVgK9oxBJW+jkgA8mDEZaIuIoNezOIVb8mUyTjKhmFjqiEgXl
# gtFdgRS4CTKwpNwUG7HF1u8HSAQLrEV+v5AFO2YgCV5NcBPTZ0avHGCetMPgDNnY
# HY/2SCFUFKeW5pRJDM92KV5hIprJpgzureiqrERB8OQnHp+/AMFrW975/9f+lOxJ
# WxQ8jMuMVryp4cv1ZwtqLVjVJ2Eyu8JpoxxNF+H/9SeZIW7BJvAQaxjiFL1FrcYf
# QCJ4UAFewix645pECwKrrGB3OVxaItkPlWhpF/yWUfEm80dJWu6w7OCHKG+m14mq
# w63+GE/SKP6XoyAC19ycGuHuXBbaDoS3HVNMpW44iXl0Iu2C60L7gQBw3mlmwoyv
# 59hhDdVtqNCScIOPNvQx3fJr5qoDQrrRFJW/Yg==
# SIG # End signature block
