<#
.SYNOPSIS
    Proxmox VE discovery provider for infrastructure monitoring.

.DESCRIPTION
    Registers a Proxmox discovery provider that queries the Proxmox VE
    REST API to discover cluster nodes and QEMU virtual machines, then
    builds a monitor plan. Works standalone or with WUG integration.

    Active Monitors (up/down):
      - Cluster health via /api2/json/cluster/status
      - Per-node status via /api2/json/nodes/{node}/status
      - Per-VM status via /api2/json/nodes/{node}/qemu/{vmid}/status/current

    Performance Monitors (stats over time):
      - Node CPU utilization via /api2/json/nodes/{node}/status  ($.data.cpu)
      - Node memory utilization via node status ($.data.memory.used)
      - Node root disk usage via node status ($.data.rootfs.used)
      - Node load average via node status ($.data.loadavg[0])
      - VM CPU utilization via /api2/json/nodes/{node}/qemu/{vmid}/status/current
      - VM memory usage via VM status ($.data.mem)

    Authentication:
      Proxmox supports two auth methods:
      1. API Tokens (PVE 6.1+) - header based: Authorization: PVEAPIToken=user@realm!tokenid=uuid
      2. Username + Password - POST /api2/json/access/ticket to get a session ticket

      For legacy WUG REST API monitors, API tokens are embedded in the
      RestApiCustomHeader field. Session tickets are short-lived and cannot
      be used for ongoing monitoring.

      For standalone discovery, both methods work. Username+password auth
      obtains a ticket for the live API calls during discovery only.

    Prerequisites:
      1. Proxmox VE 6.1+ (for API token support)
      2. API token created: Datacenter -> Permissions -> API Tokens
         OR username + password with API access
      3. Token/user must have Audit/read or Administrator role on /
      4. Device attribute 'DiscoveryHelper.Proxmox' = 'true'
      5. For WUG mode: REST API credential assigned (token as password)

    How to create a Proxmox API Token:
      1. Proxmox GUI -> Datacenter -> Permissions -> API Tokens -> Add
      2. Select user (e.g. root@pam or a dedicated monitoring user)
      3. Set Token ID (e.g. 'monitoring')
      4. UNCHECK 'Privilege Separation' for full user permissions
         OR create a dedicated PVEAuditor role token for read-only
      5. Copy the token value (shown only once): xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
      6. The full token string for auth is: user@realm!tokenid=secret-uuid

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Requires: DiscoveryHelpers.ps1 loaded first
    Encoding: UTF-8 with BOM

    Proxmox API Token Security:
    - Tokens inherit the user's permissions unless Privilege Separation is on.
    - Use a dedicated monitoring user with PVEAuditor role for least privilege.
    - Tokens do not expire unless deleted. Rotate periodically.
    - The token is stored in the DPAPI vault (encrypted) for discovery.
    - Legacy WUG pushes also embed the token in monitor custom headers.
      Strict runner push is blocked; do not treat these monitor definitions
      as secret-free.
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

# ============================================================================
# Proxmox Discovery Provider
# ============================================================================

function Get-ProxmoxWUGInventoryPlan {
    <#
    .SYNOPSIS
        Merges inventory per resolved WUG device, preserving node identity when a cluster shares its device.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$DevicePlan,

        [Parameter(Mandatory = $true)]
        [hashtable]$DeviceMap
    )

    $inventory = @{}
    $sourceKeys = @($DeviceMap.Keys | Sort-Object @{
        Expression = { if ($DevicePlan[$_].Type -eq 'Cluster') { 0 } else { 1 } }
    }, @{ Expression = { [string]$_ } })
    foreach ($key in $sourceKeys) {
        if (-not $DevicePlan.Contains($key)) { throw "No Proxmox inventory source exists for '$key'." }
        $source = $DevicePlan[$key]
        $id = [int]$DeviceMap[$key]
        if ($id -le 0) { throw "Invalid WUG device ID for '$key'." }
        $deviceKey = [string]$id
        if (-not $inventory.ContainsKey($deviceKey)) {
            $inventory[$deviceKey] = [PSCustomObject]@{ DeviceId = $id; Name = $source.Name; Attributes = [ordered]@{} }
        }
        $inventory[$deviceKey].Name = $source.Name
        foreach ($entry in $source.Attrs.GetEnumerator()) {
            if ($null -ne $entry.Value -and -not [string]::IsNullOrWhiteSpace([string]$entry.Value)) {
                $inventory[$deviceKey].Attributes[$entry.Key] = $entry.Value
            }
        }
    }
    return $inventory
}

Register-DiscoveryProvider -Name 'Proxmox' `
    -MatchAttribute 'DiscoveryHelper.Proxmox' `
    -AuthType 'BearerToken' `
    -DefaultPort 8006 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $true `
    -DiscoverScript {
        param($ctx)

        # Ensure TLS 1.2 for Proxmox API (PS 5.1 defaults to TLS 1.0)
        if ([System.Net.ServicePointManager]::SecurityProtocol -notmatch 'Tls12') {
            [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
        }

        # Compiled SSL bypass for PS 5.1 — scriptblock delegates get GC'd,
        # causing intermittent "connection was closed unexpectedly" errors.
        if ($PSVersionTable.PSEdition -ne 'Core') {
            if (-not ([System.Management.Automation.PSTypeName]'SSLValidator').Type) {
                Add-Type -TypeDefinition @"
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class SSLValidator {
    private static bool OnValidateCertificate(
        object sender,
        X509Certificate certificate,
        X509Chain chain,
        SslPolicyErrors sslPolicyErrors) {
        return true;
    }
    public static void OverrideValidation() {
        ServicePointManager.ServerCertificateValidationCallback =
            new RemoteCertificateValidationCallback(OnValidateCertificate);
        ServicePointManager.Expect100Continue = false;
        ServicePointManager.DefaultConnectionLimit = 64;
        ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12;
    }
}
"@
            }
        }

        $items = @()
        $baseUri    = $ctx.BaseUri
        $deviceIP   = $ctx.DeviceIP
        $ignoreCert = if ($ctx.IgnoreCertErrors) { '1' } else { '0' }
        $attrValue  = $ctx.AttributeValue

        # --- Resolve live API credential ---
        # Supports two modes:
        #   1. API Token: passed via $ctx.Credential.ApiToken (preferred)
        #   2. Username + Password: passed via $ctx.Credential (Username/Password keys)
        #      Obtains a session ticket via POST /access/ticket for live calls
        # Legacy: AttributeValue is still checked for backward compatibility
        #   but tokens should be passed via -Credential, not -AttributeValue.
        $tokenValue = $null
        $ticketCookie = $null
        $csrfToken = $null

        if ($ctx.Credential -and $ctx.Credential.ApiToken) {
            $tokenValue = $ctx.Credential.ApiToken
        }
        elseif ($attrValue -and $attrValue -ne 'true' -and $attrValue.Length -gt 10) {
            # Legacy: token passed via AttributeValue (backward compat)
            $tokenValue = $attrValue
        }
        elseif ($ctx.Credential -and $ctx.Credential.Username -and $ctx.Credential.Password) {
            # Username + Password mode: get a session ticket for live calls
            Write-Verbose "Authenticating to Proxmox with username+password..."
            try {
                $ticketUri = "${baseUri}/api2/json/access/ticket"
                $ticketBody = "username=$([uri]::EscapeDataString($ctx.Credential.Username))&password=$([uri]::EscapeDataString($ctx.Credential.Password))"
                if ($PSVersionTable.PSEdition -eq 'Core') {
                    $ticketParams = @{
                        Uri         = $ticketUri
                        Method      = 'POST'
                        Body        = $ticketBody
                        ContentType = 'application/x-www-form-urlencoded'
                    }
                    if ($ignoreCert -eq '1') { $ticketParams.SkipCertificateCheck = $true }
                    $ticketResp = Invoke-RestMethod @ticketParams -ErrorAction Stop
                }
                else {
                    if ($ignoreCert -eq '1') {
                        [SSLValidator]::OverrideValidation()
                    }
                    $ticketResp = Invoke-RestMethod -Uri $ticketUri -Method POST -Body $ticketBody `
                        -ContentType 'application/x-www-form-urlencoded' -ErrorAction Stop
                }
                if ($ticketResp.data.ticket) {
                    $ticketCookie = $ticketResp.data.ticket
                    $csrfToken = $ticketResp.data.CSRFPreventionToken
                    Write-Verbose "Proxmox ticket obtained (username+password auth)"
                }
                else {
                    Write-Warning "Proxmox ticket response did not contain a ticket."
                }
            }
            catch {
                Write-Warning "Failed to authenticate to Proxmox with username+password: $_"
            }
        }

        $apiHost = $deviceIP
        $apiPort = [string]$ctx.Port

        # Base URL prefix used by the live API helper below (discovery time)
        $apiBase = "https://${apiHost}:${apiPort}/api2/json"

        # ================================================================
        # Live API helper (for discovery calls, NOT stored in monitors)
        # Handles Cookie as a restricted header on PS 5.1 via Cookies collection
        # ================================================================
        $invokeApi = {
            param([string]$Url, [string]$HdrName, [string]$HdrVal, [string]$SkipSsl)
            if ($PSVersionTable.PSEdition -eq 'Core') {
                $p = @{
                    Uri                 = $Url
                    Method              = 'GET'
                    Headers             = @{ $HdrName = $HdrVal }
                    SkipHeaderValidation = $true
                }
                if ($SkipSsl -eq '1') { $p.SkipCertificateCheck = $true }
                Invoke-RestMethod @p -ErrorAction Stop
            }
            else {
                if ($SkipSsl -eq '1') {
                    [SSLValidator]::OverrideValidation()
                }
                if ($HdrName -eq 'Cookie') {
                    $ws = New-Object Microsoft.PowerShell.Commands.WebRequestSession
                    $parsed = [System.Uri]$Url
                    $parts = $HdrVal -split '=', 2
                    $ws.Cookies.Add((New-Object System.Net.Cookie($parts[0], $parts[1], '/', $parsed.Host)))
                    Invoke-RestMethod -Uri $Url -Method GET -WebSession $ws -ErrorAction Stop
                }
                else {
                    Invoke-RestMethod -Uri $Url -Method GET -Headers @{ $HdrName = $HdrVal } -ErrorAction Stop
                }
            }
        }

        # Parse auth for live calls
        $hdrName = $null; $hdrVal = $null
        if ($tokenValue) {
            $hdrName = 'Authorization'
            $hdrVal  = "PVEAPIToken=$tokenValue"
        }
        elseif ($ticketCookie) {
            # Ticket auth: pass cookie via Cookie header for live calls
            $hdrName = 'Cookie'
            $hdrVal  = "PVEAuthCookie=$ticketCookie"
        }

        # ================================================================
        # Phase 1: Live API enumeration
        # ================================================================
        $nodeMap = @{}   # nodeName -> IP
        $vmMap   = @{}   # vmid -> @{ Name; IP; Node; Status; Cpus; MaxMem; MaxDisk; Type }
        $ctMap   = @{}   # vmid -> @{ Name; IP; Node; Status; Cpus; MaxMem; MaxDisk; Type }
        $nodeStorageMap = @{} # nodeName -> @(@{ Name; Type })
        $poolMap = @()       # @('poolid1','poolid2',...)
        $sdnObjectMap = @()  # @(@{ Collection; Key; Id })

        if ($hdrName) {
            # Node IPs from /cluster/status
            try {
                $resp = & $invokeApi "${baseUri}/api2/json/cluster/status" $hdrName $hdrVal $ignoreCert
                if ($resp.data) {
                    foreach ($e in $resp.data) {
                        if ($e.type -eq 'node' -and $e.ip) { $nodeMap[$e.name] = $e.ip }
                    }
                }
            }
            catch { Write-Warning "Could not query cluster status for node IPs: $_" }

            # Ensure all nodes are in nodeMap
            try {
                $resp = & $invokeApi "${baseUri}/api2/json/nodes" $hdrName $hdrVal $ignoreCert
                if ($resp.data) {
                    foreach ($n in $resp.data) {
                        if ($n.node -and -not $nodeMap.ContainsKey($n.node)) {
                            $nodeMap[$n.node] = $null
                        }
                    }
                }
            }
            catch { Write-Warning "Could not query node list: $_" }

            # VMs per node + guest agent IPs
            foreach ($node in @($nodeMap.Keys)) {
                $nodeStorageMap[$node] = @()

                # Storage objects per node
                try {
                    $resp = & $invokeApi "${baseUri}/api2/json/nodes/${node}/storage" $hdrName $hdrVal $ignoreCert
                    if ($resp.data) {
                        $storageList = New-Object System.Collections.ArrayList
                        foreach ($st in $resp.data) {
                            if (-not $st.storage) { continue }
                            [void]$storageList.Add(@{
                                Name = [string]$st.storage
                                Type = if ($st.type) { [string]$st.type } else { 'unknown' }
                            })
                        }
                        $nodeStorageMap[$node] = @($storageList)
                    }
                }
                catch {
                    Write-Verbose "Could not query storage list on node ${node}: $_"
                }

                try {
                    $resp = & $invokeApi "${baseUri}/api2/json/nodes/${node}/qemu" $hdrName $hdrVal $ignoreCert
                    if ($resp.data) {
                        foreach ($vm in $resp.data) {
                            if (-not $vm.vmid) { continue }
                            $vmIP = $null
                            if ($vm.status -eq 'running') {
                                try {
                                    $agentUrl = "${baseUri}/api2/json/nodes/${node}/qemu/$($vm.vmid)/agent/network-get-interfaces"
                                    $agentResp = & $invokeApi $agentUrl $hdrName $hdrVal $ignoreCert
                                    if ($agentResp.data.result) {
                                        foreach ($iface in $agentResp.data.result) {
                                            if ($iface.name -eq 'lo') { continue }
                                            if ($iface.'ip-addresses') {
                                                $v4 = $iface.'ip-addresses' | Where-Object {
                                                    $_.'ip-address-type' -eq 'ipv4'
                                                } | Select-Object -First 1
                                                if ($v4 -and $v4.'ip-address' -ne '127.0.0.1') {
                                                    $vmIP = $v4.'ip-address'
                                                    break
                                                }
                                            }
                                        }
                                    }
                                }
                                catch { <# Guest agent not available #> }
                            }
                            $vmMap[[string]$vm.vmid] = @{
                                Name    = $vm.name
                                IP      = $vmIP
                                Node    = $node
                                Status  = $vm.status
                                Cpus    = $vm.cpus
                                MaxMem  = $vm.maxmem
                                MaxDisk = $vm.maxdisk
                                Type    = 'qemu'
                            }
                        }
                    }
                }
                catch { Write-Warning "Could not query VMs on node ${node}: $_" }

                # LXC containers per node
                try {
                    $resp = & $invokeApi "${baseUri}/api2/json/nodes/${node}/lxc" $hdrName $hdrVal $ignoreCert
                    if ($resp.data) {
                        foreach ($ct in $resp.data) {
                            if (-not $ct.vmid) { continue }
                            $ctIP = $null
                            # LXC containers often expose IP in status/current or via config
                            if ($ct.status -eq 'running') {
                                try {
                                    $ctStatusUrl = "${baseUri}/api2/json/nodes/${node}/lxc/$($ct.vmid)/status/current"
                                    $ctStatusResp = & $invokeApi $ctStatusUrl $hdrName $hdrVal $ignoreCert
                                    if ($ctStatusResp.data) {
                                        # Try common network config pattern: net0 "ip=x.x.x.x/24,..."
                                        $cfgUrl = "${baseUri}/api2/json/nodes/${node}/lxc/$($ct.vmid)/config"
                                        try {
                                            $cfgResp = & $invokeApi $cfgUrl $hdrName $hdrVal $ignoreCert
                                            if ($cfgResp.data) {
                                                foreach ($prop in $cfgResp.data.PSObject.Properties) {
                                                    if ($prop.Name -match '^net\d+$' -and $prop.Value -match 'ip=([^/,]+)') {
                                                        $candidateIP = $Matches[1]
                                                        if ($candidateIP -ne '127.0.0.1' -and $candidateIP -ne '0.0.0.0') {
                                                            $ctIP = $candidateIP
                                                            break
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                        catch { <# Config query not available #> }
                                    }
                                }
                                catch { <# Status query failed #> }
                            }
                            $ctMap[[string]$ct.vmid] = @{
                                Name    = $ct.name
                                IP      = $ctIP
                                Node    = $node
                                Status  = $ct.status
                                Cpus    = $ct.cpus
                                MaxMem  = $ct.maxmem
                                MaxDisk = $ct.maxdisk
                                Type    = 'lxc'
                            }
                        }
                    }
                }
                catch { Write-Warning "Could not query LXC containers on node ${node}: $_" }
            }
        }

        $storageCount = 0
        foreach ($k in $nodeStorageMap.Keys) { $storageCount += @($nodeStorageMap[$k]).Count }
        Write-Host "  Topology: $($nodeMap.Count) nodes, $($vmMap.Count) VMs, $($ctMap.Count) containers, $storageCount storage objects" -ForegroundColor DarkGray

        # ================================================================
        # Phase 2: Validate metrics return numeric data
        # ================================================================
        # Probe each node/VM/CT status endpoint and verify that the JSON
        # paths used by performance monitors extract numeric values.
        # Dropped metrics are not added to the plan. Active monitors are
        # always kept (they only check HTTP status, not numeric values).

        # Define the metric sets once (reused in Phase 3 plan building)
        $clusterPerfDefs = @(
            @{ Name = 'Proxmox - Cluster Quorate';   JsonPath = '$.data[0].quorate'; Key = 'quorate';  Field = 'data[0].quorate' }
            @{ Name = 'Proxmox - Cluster Node Count'; JsonPath = '$.data[0].nodes';   Key = 'nodecount'; Field = 'data[0].nodes' }
        )
        $nodePerfDefs = @(
            @{ Name = 'Proxmox - Node CPU';            JsonPath = '$.data.cpu';            Key = 'cpu';         Field = 'cpu' }
            @{ Name = 'Proxmox - Node CPU IO Wait';    JsonPath = '$.data.wait';           Key = 'iowait';     Field = 'wait' }
            @{ Name = 'Proxmox - Node CPU Max';        JsonPath = '$.data.cpuinfo.cpus';   Key = 'cpumax';     Field = 'cpuinfo.cpus' }
            @{ Name = 'Proxmox - Node Memory Used';    JsonPath = '$.data.memory.used';    Key = 'memused';    Field = 'memory.used' }
            @{ Name = 'Proxmox - Node Memory Free';    JsonPath = '$.data.memory.free';    Key = 'memfree';    Field = 'memory.free' }
            @{ Name = 'Proxmox - Node Memory Total';   JsonPath = '$.data.memory.total';   Key = 'memtotal';   Field = 'memory.total' }
            @{ Name = 'Proxmox - Node Swap Used';      JsonPath = '$.data.swap.used';      Key = 'swapused';   Field = 'swap.used' }
            @{ Name = 'Proxmox - Node Swap Free';      JsonPath = '$.data.swap.free';      Key = 'swapfree';   Field = 'swap.free' }
            @{ Name = 'Proxmox - Node Swap Total';     JsonPath = '$.data.swap.total';     Key = 'swaptotal';  Field = 'swap.total' }
            @{ Name = 'Proxmox - Node Disk Used';      JsonPath = '$.data.rootfs.used';    Key = 'diskused';   Field = 'rootfs.used' }
            @{ Name = 'Proxmox - Node Disk Free';      JsonPath = '$.data.rootfs.free';    Key = 'diskfree';   Field = 'rootfs.free' }
            @{ Name = 'Proxmox - Node Disk Total';     JsonPath = '$.data.rootfs.total';   Key = 'disktotal';  Field = 'rootfs.total' }
            @{ Name = 'Proxmox - Node Load Avg 1m';    JsonPath = '$.data.loadavg[0]';     Key = 'loadavg1';   Field = 'loadavg[0]' }
            @{ Name = 'Proxmox - Node Load Avg 5m';    JsonPath = '$.data.loadavg[1]';     Key = 'loadavg5';   Field = 'loadavg[1]' }
            @{ Name = 'Proxmox - Node Load Avg 15m';   JsonPath = '$.data.loadavg[2]';     Key = 'loadavg15';  Field = 'loadavg[2]' }
            @{ Name = 'Proxmox - Node Uptime';         JsonPath = '$.data.uptime';         Key = 'uptime';     Field = 'uptime' }
        )
        $guestPerfDefs = @(
            @{ Name = 'CPU';        JsonPath = '$.data.cpu';       Key = 'cpu';       Field = 'cpu' }
            @{ Name = 'CPU Max';    JsonPath = '$.data.cpus';      Key = 'cpumax';    Field = 'cpus' }
            @{ Name = 'Memory';     JsonPath = '$.data.mem';       Key = 'mem';       Field = 'mem' }
            @{ Name = 'Memory Max'; JsonPath = '$.data.maxmem';    Key = 'maxmem';    Field = 'maxmem' }
            @{ Name = 'Net In';     JsonPath = '$.data.netin';     Key = 'netin';     Field = 'netin' }
            @{ Name = 'Net Out';    JsonPath = '$.data.netout';    Key = 'netout';    Field = 'netout' }
            @{ Name = 'Disk';       JsonPath = '$.data.disk';      Key = 'disk';      Field = 'disk' }
            @{ Name = 'Disk Max';   JsonPath = '$.data.maxdisk';   Key = 'maxdisk';   Field = 'maxdisk' }
            @{ Name = 'Disk Read';  JsonPath = '$.data.diskread';  Key = 'diskread';  Field = 'diskread' }
            @{ Name = 'Disk Write'; JsonPath = '$.data.diskwrite'; Key = 'diskwrite'; Field = 'diskwrite' }
            @{ Name = 'Uptime';     JsonPath = '$.data.uptime';    Key = 'uptime';    Field = 'uptime' }
        )
        $storagePerfDefs = @(
            @{ Name = 'Active';    JsonPath = '$.data.active';  Key = 'active';   Field = 'active' }
            @{ Name = 'Enabled';   JsonPath = '$.data.enabled'; Key = 'enabled';  Field = 'enabled' }
            @{ Name = 'Available'; JsonPath = '$.data.avail';   Key = 'avail';    Field = 'avail' }
            @{ Name = 'Used';      JsonPath = '$.data.used';    Key = 'used';     Field = 'used' }
            @{ Name = 'Total';     JsonPath = '$.data.total';   Key = 'total';    Field = 'total' }
        )

        # Dynamic property navigator — resolves 'memory.free' or 'loadavg[0]' on an object
        $resolveField = {
            param($obj, [string]$fieldPath)
            $cur = $obj
            foreach ($seg in $fieldPath -split '\.') {
                if ($null -eq $cur) { return $null }
                if ($seg -match '^(.+)\[(\d+)\]$') {
                    $cur = $cur.($Matches[1])
                    if ($cur -and $cur.Count -gt [int]$Matches[2]) {
                        $cur = $cur[[int]$Matches[2]]
                    } else { return $null }
                } else {
                    $cur = $cur.$seg
                }
            }
            return $cur
        }

        # Validated metric keys per entity: nodeValidated[nodeName] = @('cpu','memused',...)
        $clusterValidated = @{}
        $nodeValidated = @{}
        $guestValidated = @{}  # validated[vmid] = @('cpu','mem',...)
        $storageValidated = @{} # validated['node/storage'] = @('active','avail',...)
        $nodeCapacity = @{}    # nodeCapacity[nodeName] = @{ MemTotal; SwapTotal; DiskTotal }
        $nodeSdnEndpointHealthy = @{} # nodeName -> bool

        $poolListEndpointHealthy = $false
        $storageListEndpointHealthy = $false
        $sdnListEndpointHealthy = $false

        if ($hdrName) {
            Write-Host "  Validating cluster metrics..." -ForegroundColor DarkGray
            try {
                $clusterResp = & $invokeApi "${baseUri}/api2/json/cluster/status" $hdrName $hdrVal $ignoreCert
                $clusterData = @($clusterResp.data)
                $clusterObj = $clusterData | Where-Object { $_.type -eq 'cluster' } | Select-Object -First 1
                if (-not $clusterObj) { $clusterObj = $clusterData | Select-Object -First 1 }

                $clusterView = @{ data = @($clusterObj) }
                $validKeys = [System.Collections.Generic.List[string]]::new()
                foreach ($pm in $clusterPerfDefs) {
                    $val = & $resolveField $clusterView $pm.Field
                    if ($null -ne $val -and ($val -is [double] -or $val -is [int] -or $val -is [long] -or $val -is [decimal] -or $val -is [float] -or $val -is [single] -or "$val" -match '^\d')) {
                        $validKeys.Add($pm.Key)
                    }
                }
                $clusterValidated['cluster'] = @($validKeys)
                Write-Host "    Cluster: $($validKeys.Count)/$($clusterPerfDefs.Count) metrics validated" -ForegroundColor DarkGray
            }
            catch {
                Write-Warning "    Could not probe cluster status — keeping all cluster metrics: $_"
                $clusterValidated['cluster'] = @($clusterPerfDefs | ForEach-Object { $_.Key })
            }

            Write-Host "  Validating node metrics..." -ForegroundColor DarkGray
            foreach ($nodeName in @($nodeMap.Keys | Sort-Object)) {
                $nodeSdnEndpointHealthy[$nodeName] = $false
                try {
                    $resp = & $invokeApi "${baseUri}/api2/json/nodes/${nodeName}/status" $hdrName $hdrVal $ignoreCert
                    $d = $resp.data
                    $validKeys = [System.Collections.Generic.List[string]]::new()
                    foreach ($pm in $nodePerfDefs) {
                        $val = & $resolveField $d $pm.Field
                        if ($null -ne $val -and ($val -is [double] -or $val -is [int] -or $val -is [long] -or $val -is [decimal] -or $val -is [float] -or $val -is [single] -or "$val" -match '^\d')) {
                            $validKeys.Add($pm.Key)
                        }
                    }
                    $nodeValidated[$nodeName] = @($validKeys)
                    # Capture static totals for device attributes (not worth polling)
                    $nodeCapacity[$nodeName] = @{
                        MemTotal  = & $resolveField $d 'memory.total'
                        SwapTotal = & $resolveField $d 'swap.total'
                        DiskTotal = & $resolveField $d 'rootfs.total'
                    }
                    $dropped = $nodePerfDefs.Count - $validKeys.Count
                    if ($dropped -gt 0) {
                        Write-Host "    $nodeName`: $($validKeys.Count)/$($nodePerfDefs.Count) metrics validated ($dropped dropped)" -ForegroundColor DarkYellow
                    } else {
                        Write-Host "    $nodeName`: $($validKeys.Count)/$($nodePerfDefs.Count) metrics validated" -ForegroundColor DarkGray
                    }
                }
                catch {
                    Write-Warning "    Could not probe node $nodeName — keeping all metrics (benefit of the doubt): $_"
                    $nodeValidated[$nodeName] = @($nodePerfDefs | ForEach-Object { $_.Key })
                }
            }

            # Probe node-scoped SDN endpoints for per-node SDN active monitors
            foreach ($nodeName in @($nodeMap.Keys | Sort-Object)) {
                try {
                    $null = & $invokeApi "${baseUri}/api2/json/nodes/${nodeName}/sdn" $hdrName $hdrVal $ignoreCert
                    $nodeSdnEndpointHealthy[$nodeName] = $true
                }
                catch {
                    Write-Verbose "Proxmox node SDN endpoint unavailable on ${nodeName}: $_"
                }
            }

            # Probe optional list endpoints (Datadog parity-style up checks)
            try {
                $poolResp = & $invokeApi "${baseUri}/api2/json/pools" $hdrName $hdrVal $ignoreCert
                $poolListEndpointHealthy = $true
                if ($poolResp.data) {
                    foreach ($p in @($poolResp.data)) {
                        if ($p.poolid) { $poolMap += [string]$p.poolid }
                    }
                    $poolMap = @($poolMap | Select-Object -Unique)
                }
            }
            catch {
                Write-Verbose "Proxmox pools endpoint unavailable: $_"
            }

            try {
                $null = & $invokeApi "${baseUri}/api2/json/storage" $hdrName $hdrVal $ignoreCert
                $storageListEndpointHealthy = $true
            }
            catch {
                Write-Verbose "Proxmox storage endpoint unavailable: $_"
            }

            try {
                $null = & $invokeApi "${baseUri}/api2/json/cluster/sdn" $hdrName $hdrVal $ignoreCert
                $sdnListEndpointHealthy = $true

                $sdnCollections = @(
                    @{ Name = 'zones';       Key = 'zone' }
                    @{ Name = 'vnets';       Key = 'vnet' }
                    @{ Name = 'controllers'; Key = 'controller' }
                    @{ Name = 'ipams';       Key = 'ipam' }
                    @{ Name = 'dns';         Key = 'dns' }
                )
                foreach ($c in $sdnCollections) {
                    try {
                        $listResp = & $invokeApi "${baseUri}/api2/json/cluster/sdn/$($c.Name)" $hdrName $hdrVal $ignoreCert
                        if ($listResp.data) {
                            foreach ($obj in @($listResp.data)) {
                                $idVal = $obj.($c.Key)
                                if (-not $idVal -and $obj.id) { $idVal = $obj.id }
                                if ($idVal) {
                                    $sdnObjectMap += @{ Collection = $c.Name; Key = $c.Key; Id = [string]$idVal }
                                }
                            }
                        }
                    }
                    catch {
                        Write-Verbose "Proxmox SDN collection endpoint unavailable: $($c.Name) ($_ )"
                    }
                }
            }
            catch {
                Write-Verbose "Proxmox SDN endpoint unavailable: $_"
            }

            # Validate QEMU VMs
            Write-Host "  Validating VM metrics..." -ForegroundColor DarkGray
            foreach ($vmid in @($vmMap.Keys | Sort-Object { [int]$_ })) {
                $vmInfo = $vmMap[$vmid]
                if ($vmInfo.Status -ne 'running') {
                    # Stopped VMs — include all perf keys (benefit of the doubt)
                    $guestValidated[$vmid] = @($guestPerfDefs | ForEach-Object { $_.Key })
                    Write-Host "    $($vmInfo.Name) (VM $vmid): stopped — perf monitors included (unvalidated)" -ForegroundColor DarkYellow
                    continue
                }
                try {
                    $resp = & $invokeApi "${baseUri}/api2/json/nodes/$($vmInfo.Node)/qemu/${vmid}/status/current" $hdrName $hdrVal $ignoreCert
                    $d = $resp.data
                    $validKeys = [System.Collections.Generic.List[string]]::new()
                    foreach ($pm in $guestPerfDefs) {
                        $val = & $resolveField $d $pm.Field
                        if ($null -ne $val -and ($val -is [double] -or $val -is [int] -or $val -is [long] -or $val -is [decimal] -or $val -is [float] -or $val -is [single] -or "$val" -match '^\d')) {
                            $validKeys.Add($pm.Key)
                        }
                    }
                    $guestValidated[$vmid] = @($validKeys)
                    $dropped = $guestPerfDefs.Count - $validKeys.Count
                    if ($dropped -gt 0) {
                        Write-Host "    $($vmInfo.Name) (VM $vmid): $($validKeys.Count)/$($guestPerfDefs.Count) validated ($dropped dropped)" -ForegroundColor DarkYellow
                    } else {
                        Write-Host "    $($vmInfo.Name) (VM $vmid): $($validKeys.Count)/$($guestPerfDefs.Count) validated" -ForegroundColor DarkGray
                    }
                }
                catch {
                    Write-Warning "    Could not probe VM $($vmInfo.Name) ($vmid) — keeping all: $_"
                    $guestValidated[$vmid] = @($guestPerfDefs | ForEach-Object { $_.Key })
                }
            }

            # Validate per-storage metrics
            if ($nodeStorageMap.Count -gt 0) {
                Write-Host "  Validating storage metrics..." -ForegroundColor DarkGray
                foreach ($nodeName in @($nodeStorageMap.Keys | Sort-Object)) {
                    foreach ($st in @($nodeStorageMap[$nodeName])) {
                        $storageName = $st.Name
                        if (-not $storageName) { continue }
                        $svKey = "${nodeName}/${storageName}"
                        try {
                            $resp = & $invokeApi "${baseUri}/api2/json/nodes/${nodeName}/storage/${storageName}/status" $hdrName $hdrVal $ignoreCert
                            $d = $resp.data
                            $validKeys = [System.Collections.Generic.List[string]]::new()
                            foreach ($pm in $storagePerfDefs) {
                                $val = & $resolveField $d $pm.Field
                                if ($null -ne $val -and ($val -is [double] -or $val -is [int] -or $val -is [long] -or $val -is [decimal] -or $val -is [float] -or $val -is [single] -or "$val" -match '^\d')) {
                                    $validKeys.Add($pm.Key)
                                }
                            }
                            $storageValidated[$svKey] = @($validKeys)
                        }
                        catch {
                            Write-Verbose "Could not probe storage ${storageName} on ${nodeName} — keeping all metrics: $_"
                            $storageValidated[$svKey] = @($storagePerfDefs | ForEach-Object { $_.Key })
                        }
                    }
                }
            }

            # Validate LXC containers
            if ($ctMap.Count -gt 0) {
                Write-Host "  Validating container metrics..." -ForegroundColor DarkGray
                foreach ($ctid in @($ctMap.Keys | Sort-Object { [int]$_ })) {
                    $ctInfo = $ctMap[$ctid]
                    if ($ctInfo.Status -ne 'running') {
                        $guestValidated[$ctid] = @($guestPerfDefs | ForEach-Object { $_.Key })
                        Write-Host "    $($ctInfo.Name) (CT $ctid): stopped — perf monitors included (unvalidated)" -ForegroundColor DarkYellow
                        continue
                    }
                    try {
                        $resp = & $invokeApi "${baseUri}/api2/json/nodes/$($ctInfo.Node)/lxc/${ctid}/status/current" $hdrName $hdrVal $ignoreCert
                        $d = $resp.data
                        $validKeys = [System.Collections.Generic.List[string]]::new()
                        foreach ($pm in $guestPerfDefs) {
                            $val = & $resolveField $d $pm.Field
                            if ($null -ne $val -and ($val -is [double] -or $val -is [int] -or $val -is [long] -or $val -is [decimal] -or $val -is [float] -or $val -is [single] -or "$val" -match '^\d')) {
                                $validKeys.Add($pm.Key)
                            }
                        }
                        $guestValidated[$ctid] = @($validKeys)
                        $dropped = $guestPerfDefs.Count - $validKeys.Count
                        if ($dropped -gt 0) {
                            Write-Host "    $($ctInfo.Name) (CT $ctid): $($validKeys.Count)/$($guestPerfDefs.Count) validated ($dropped dropped)" -ForegroundColor DarkYellow
                        } else {
                            Write-Host "    $($ctInfo.Name) (CT $ctid): $($validKeys.Count)/$($guestPerfDefs.Count) validated" -ForegroundColor DarkGray
                        }
                    }
                    catch {
                        Write-Warning "    Could not probe container $($ctInfo.Name) ($ctid) — keeping all: $_"
                        $guestValidated[$ctid] = @($guestPerfDefs | ForEach-Object { $_.Key })
                    }
                }
            }

            # Summary
            $totalNodeMetrics = ($nodeValidated.Values | ForEach-Object { $_.Count } | Measure-Object -Sum).Sum
            $totalGuestMetrics = ($guestValidated.Values | ForEach-Object { $_.Count } | Measure-Object -Sum).Sum
            Write-Host "  Validation: $totalNodeMetrics node metrics + $totalGuestMetrics guest metrics confirmed" -ForegroundColor DarkGray
        }
        else {
            # No auth — cannot validate, accept all
            $clusterValidated['cluster'] = @($clusterPerfDefs | ForEach-Object { $_.Key })
            foreach ($n in $nodeMap.Keys) { $nodeValidated[$n] = @($nodePerfDefs | ForEach-Object { $_.Key }) }
            foreach ($v in $vmMap.Keys)   { $guestValidated[$v] = @($guestPerfDefs | ForEach-Object { $_.Key }) }
            foreach ($c in $ctMap.Keys)   { $guestValidated[$c] = @($guestPerfDefs | ForEach-Object { $_.Key }) }
            foreach ($nodeName in $nodeStorageMap.Keys) {
                foreach ($st in @($nodeStorageMap[$nodeName])) {
                    if (-not $st.Name) { continue }
                    $storageValidated["${nodeName}/$($st.Name)"] = @($storagePerfDefs | ForEach-Object { $_.Key })
                }
            }
        }

        # ================================================================
        # Phase 3: Build fully-resolved monitor plan
        # ================================================================
        # Each monitor gets a unique, hardcoded URL with the actual
        # node name / VMID baked in. WUG REST API monitors only support
        # %Device.Address%, %Device.Hostname%, and credential variables —
        # custom device attributes CANNOT be used in URLs.
        # Legacy monitor authentication uses the literal token in the custom
        # header, not the device's REST API credential.

        $apiBase = "https://${apiHost}:${apiPort}/api2/json"

        $baseAttrs = @{
            'Proxmox.ApiHost' = $apiHost
            'Proxmox.ApiPort' = $apiPort
            'DiscoveryHelper.Proxmox' = 'true'
            'DiscoveryHelper.Proxmox.LastRun' = (Get-Date).ToUniversalTime().ToString('o')
        }

        # Auth via RestApiCustomHeader with the actual token baked in.
        # WUG does NOT resolve %Credential.Password% in CustomHeader fields,
        # so we hardcode the full PVEAPIToken header at plan-generation time.
        # The credential is still created in WUG for device assignment, but
        # the actual auth goes through this header on each monitor.
        # UseAnonymous='1' disables Basic auth so WUG does not send its own
        # Authorization header.
        if ($tokenValue) {
            $tplAuthHeader = "Authorization:PVEAPIToken=$tokenValue"
        } else {
            # Ticket-based auth — no persistent token available for monitors
            $tplAuthHeader = ''
            Write-Warning "No API token available. Monitors will not have auth headers. Use -AuthMethod Token for WUG push."
        }

        # Common active monitor params
        $activeBase = @{
            RestApiMethod                 = 'GET'
            RestApiTimeoutMs              = 10000
            RestApiIgnoreCertErrors       = $ignoreCert
            RestApiUseAnonymous           = '1'
            RestApiCustomHeader           = $tplAuthHeader
            RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'
        }
        # Common perf monitor params
        $perfBase = @{
            RestApiHttpMethod         = 'GET'
            RestApiHttpTimeoutMs      = 10000
            RestApiIgnoreCertErrors   = $ignoreCert
            RestApiUseAnonymousAccess = '1'
            RestApiCustomHeader       = $tplAuthHeader
        }

        # --- Cluster device (the API entry point) ---
        $clusterAttrs = $baseAttrs.Clone()
        $clusterAttrs['Proxmox.DeviceType'] = 'Cluster'
        $clusterAttrs['Proxmox.NodeCount'] = [string]$nodeMap.Count
        $clusterAttrs['Proxmox.VMCount'] = [string]$vmMap.Count
        $clusterAttrs['Proxmox.CTCount'] = [string]$ctMap.Count

        $clusterUrl = "${apiBase}/cluster/status"
        $nodeListUrl = "${apiBase}/nodes"
        $poolListUrl = "${apiBase}/pools"
        $storageListUrl = "${apiBase}/storage"
        $sdnListUrl = "${apiBase}/cluster/sdn"

        $aParams = $activeBase.Clone()
        $aParams['RestApiUrl'] = $clusterUrl
        $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data'][0]['type']`",`"AttributeType`":3,`"ComparisonType`":14}]"
        $items += New-DiscoveredItem `
            -Name "Proxmox - Cluster Status" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams $aParams `
            -UniqueKey "Proxmox:cluster:active:status" `
            -Attributes $clusterAttrs `
            -Tags @('proxmox', 'cluster')

        $aParams = $activeBase.Clone()
        $aParams['RestApiUrl'] = $nodeListUrl
        $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data'][0]['node']`",`"AttributeType`":3,`"ComparisonType`":14}]"
        $items += New-DiscoveredItem `
            -Name "Proxmox - Node List" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams $aParams `
            -UniqueKey "Proxmox:cluster:active:nodelist" `
            -Attributes $clusterAttrs `
            -Tags @('proxmox', 'cluster')

        if ($poolListEndpointHealthy) {
            $aParams = $activeBase.Clone()
            $aParams['RestApiUrl'] = $poolListUrl
            $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data']`",`"AttributeType`":3,`"ComparisonType`":14}]"
            $items += New-DiscoveredItem `
                -Name "Proxmox - Pool List" `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams $aParams `
                -UniqueKey "Proxmox:cluster:active:poollist" `
                -Attributes $clusterAttrs `
                -Tags @('proxmox', 'cluster', 'pool')

            foreach ($poolId in @($poolMap)) {
                $poolUrl = "${apiBase}/pools/${poolId}"
                $poolAttrs = $clusterAttrs.Clone()
                $poolAttrs['Proxmox.PoolId'] = [string]$poolId

                $aParams = $activeBase.Clone()
                $aParams['RestApiUrl'] = $poolUrl
                $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data']['poolid']`",`"AttributeType`":3,`"ComparisonType`":14}]"
                $items += New-DiscoveredItem `
                    -Name "Proxmox - Pool ${poolId} Status" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams $aParams `
                    -UniqueKey "Proxmox:cluster:pool:${poolId}:active:status" `
                    -Attributes $poolAttrs `
                    -Tags @('proxmox', 'cluster', 'pool', $poolId)
            }
        }

        if ($storageListEndpointHealthy) {
            $aParams = $activeBase.Clone()
            $aParams['RestApiUrl'] = $storageListUrl
            $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data']`",`"AttributeType`":3,`"ComparisonType`":14}]"
            $items += New-DiscoveredItem `
                -Name "Proxmox - Storage List" `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams $aParams `
                -UniqueKey "Proxmox:cluster:active:storagelist" `
                -Attributes $clusterAttrs `
                -Tags @('proxmox', 'cluster', 'storage')
        }

        if ($sdnListEndpointHealthy) {
            $aParams = $activeBase.Clone()
            $aParams['RestApiUrl'] = $sdnListUrl
            $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data']`",`"AttributeType`":3,`"ComparisonType`":14}]"
            $items += New-DiscoveredItem `
                -Name "Proxmox - SDN List" `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams $aParams `
                -UniqueKey "Proxmox:cluster:active:sdnlist" `
                -Attributes $clusterAttrs `
                -Tags @('proxmox', 'cluster', 'sdn')

            foreach ($sdnObj in @($sdnObjectMap)) {
                $sdnUrl = "${apiBase}/cluster/sdn/$($sdnObj.Collection)/$($sdnObj.Id)"
                $sdnAttrs = $clusterAttrs.Clone()
                $sdnAttrs['Proxmox.SdnCollection'] = [string]$sdnObj.Collection
                $sdnAttrs['Proxmox.SdnId'] = [string]$sdnObj.Id

                $aParams = $activeBase.Clone()
                $aParams['RestApiUrl'] = $sdnUrl
                $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data']['$($sdnObj.Key)']`",`"AttributeType`":3,`"ComparisonType`":14}]"
                $items += New-DiscoveredItem `
                    -Name "Proxmox - SDN $($sdnObj.Collection) $($sdnObj.Id) Status" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams $aParams `
                    -UniqueKey "Proxmox:cluster:sdn:$($sdnObj.Collection):$($sdnObj.Id):active:status" `
                    -Attributes $sdnAttrs `
                    -Tags @('proxmox', 'cluster', 'sdn', $sdnObj.Collection, $sdnObj.Id)
            }
        }

        # Cluster performance monitors — only validated metrics
        $validClusterKeys = if ($clusterValidated.ContainsKey('cluster')) { $clusterValidated['cluster'] } else { @($clusterPerfDefs | ForEach-Object { $_.Key }) }
        foreach ($pm in $clusterPerfDefs) {
            if ($validClusterKeys -notcontains $pm.Key) { continue }
            $pParams = $perfBase.Clone()
            $pParams['RestApiUrl']      = $clusterUrl
            $pParams['RestApiJsonPath'] = $pm.JsonPath
            $items += New-DiscoveredItem `
                -Name $pm.Name `
                -ItemType 'PerformanceMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams $pParams `
                -UniqueKey "Proxmox:cluster:perf:$($pm.Key)" `
                -Attributes $clusterAttrs `
                -Tags @('proxmox', 'cluster')
        }

        # --- Per-Node items ---
        foreach ($nodeName in @($nodeMap.Keys | Sort-Object)) {
            $nodeIP = $nodeMap[$nodeName]
            $nodeStatusUrl = "${apiBase}/nodes/${nodeName}/status"

            $nodeAttrs = $baseAttrs.Clone()
            $nodeAttrs['Proxmox.DeviceType'] = 'Node'
            $nodeAttrs['Proxmox.NodeName']   = $nodeName
            if ($nodeIP) { $nodeAttrs['Proxmox.NodeIP'] = $nodeIP }

            # Store static capacity totals as attributes (not worth polling)
            if ($nodeCapacity.ContainsKey($nodeName)) {
                $cap = $nodeCapacity[$nodeName]
                if ($cap.MemTotal)  { $nodeAttrs['Proxmox.NodeMemTotal']  = [string]$cap.MemTotal }
                if ($cap.SwapTotal) { $nodeAttrs['Proxmox.NodeSwapTotal'] = [string]$cap.SwapTotal }
                if ($cap.DiskTotal) { $nodeAttrs['Proxmox.NodeDiskTotal'] = [string]$cap.DiskTotal }
            }

            # Active monitor — DOWN if $.data.uptime is null
            $aParams = $activeBase.Clone()
            $aParams['RestApiUrl'] = $nodeStatusUrl
            $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data']['uptime']`",`"AttributeType`":3,`"ComparisonType`":14}]"
            $items += New-DiscoveredItem `
                -Name "Proxmox - Node ${nodeName} Status" `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams $aParams `
                -UniqueKey "Proxmox:node:${nodeName}:active:status" `
                -Attributes $nodeAttrs `
                -Tags @('proxmox', 'node', $nodeName, $(if ($nodeIP) { $nodeIP } else { 'no-ip' }))

            # Node-scoped SDN API availability
            if ($nodeSdnEndpointHealthy.ContainsKey($nodeName) -and $nodeSdnEndpointHealthy[$nodeName]) {
                $nodeSdnUrl = "${apiBase}/nodes/${nodeName}/sdn"
                $aParams = $activeBase.Clone()
                $aParams['RestApiUrl'] = $nodeSdnUrl
                $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data']`",`"AttributeType`":3,`"ComparisonType`":14}]"
                $items += New-DiscoveredItem `
                    -Name "Proxmox - Node ${nodeName} SDN Status" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams $aParams `
                    -UniqueKey "Proxmox:node:${nodeName}:active:sdn" `
                    -Attributes $nodeAttrs `
                    -Tags @('proxmox', 'node', 'sdn', $nodeName, $(if ($nodeIP) { $nodeIP } else { 'no-ip' }))
            }

            # Per-storage active/perf monitors on this node
            foreach ($st in @($nodeStorageMap[$nodeName])) {
                $storageName = $st.Name
                if (-not $storageName) { continue }
                $storageType = if ($st.Type) { $st.Type } else { 'unknown' }
                $storageStatusUrl = "${apiBase}/nodes/${nodeName}/storage/${storageName}/status"

                $storageAttrs = $nodeAttrs.Clone()
                $storageAttrs['Proxmox.StorageName'] = $storageName
                $storageAttrs['Proxmox.StorageType'] = $storageType

                # Active monitor — DOWN if active does not contain '1'
                $aParams = $activeBase.Clone()
                $aParams['RestApiUrl'] = $storageStatusUrl
                $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data']['active']`",`"AttributeType`":1,`"ComparisonType`":3,`"CompareValue`":`"1`"}]"
                $items += New-DiscoveredItem `
                    -Name "Proxmox - Storage ${storageName} on ${nodeName} Status" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams $aParams `
                    -UniqueKey "Proxmox:node:${nodeName}:storage:${storageName}:active:status" `
                    -Attributes $storageAttrs `
                    -Tags @('proxmox', 'node', 'storage', $nodeName, $storageName, $storageType)

                $svKey = "${nodeName}/${storageName}"
                $validStorageKeys = if ($storageValidated.ContainsKey($svKey)) { $storageValidated[$svKey] } else { @($storagePerfDefs | ForEach-Object { $_.Key }) }
                foreach ($pm in $storagePerfDefs) {
                    if ($validStorageKeys -notcontains $pm.Key) { continue }
                    $pParams = $perfBase.Clone()
                    $pParams['RestApiUrl']      = $storageStatusUrl
                    $pParams['RestApiJsonPath'] = $pm.JsonPath
                    $items += New-DiscoveredItem `
                        -Name "Proxmox - Storage ${storageName} on ${nodeName} $($pm.Name)" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams $pParams `
                        -UniqueKey "Proxmox:node:${nodeName}:storage:${storageName}:perf:$($pm.Key)" `
                        -Attributes $storageAttrs `
                        -Tags @('proxmox', 'node', 'storage', $nodeName, $storageName, $storageType)
                }
            }

            # Performance monitors — only validated metrics
            $validNodeKeys = if ($nodeValidated.ContainsKey($nodeName)) { $nodeValidated[$nodeName] } else { @($nodePerfDefs | ForEach-Object { $_.Key }) }
            foreach ($pm in $nodePerfDefs) {
                if ($validNodeKeys -notcontains $pm.Key) { continue }
                $pParams = $perfBase.Clone()
                $pParams['RestApiUrl']      = $nodeStatusUrl
                $pParams['RestApiJsonPath'] = $pm.JsonPath
                $items += New-DiscoveredItem `
                    -Name "Proxmox - Node ${nodeName} $($pm.Name -replace '^Proxmox - Node ','')" `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams $pParams `
                    -UniqueKey "Proxmox:node:${nodeName}:perf:$($pm.Key)" `
                    -Attributes $nodeAttrs `
                    -Tags @('proxmox', 'node', $nodeName, $(if ($nodeIP) { $nodeIP } else { 'no-ip' }))
            }
        }

        # --- Per-VM items ---
        foreach ($vmid in @($vmMap.Keys | Sort-Object { [int]$_ })) {
            $vmInfo = $vmMap[$vmid]
            $vmName = if ($vmInfo.Name) { $vmInfo.Name } else { "vm-$vmid" }
            $vmIP   = $vmInfo.IP
            $vmNode = $vmInfo.Node
            $vmStatusUrl = "${apiBase}/nodes/${vmNode}/qemu/${vmid}/status/current"

            $vmAttrs = $baseAttrs.Clone()
            $vmAttrs['Proxmox.DeviceType'] = 'VM'
            $vmAttrs['Proxmox.VMID']       = [string]$vmid
            $vmAttrs['Proxmox.VMName']     = $vmName
            $vmAttrs['Proxmox.ParentNode'] = $vmNode
            $vmAttrs['Proxmox.VMStatus']   = $vmInfo.Status
            if ($vmIP)          { $vmAttrs['Proxmox.VMIP']      = $vmIP }
            if ($vmInfo.Cpus)   { $vmAttrs['Proxmox.VMCpus']    = [string]$vmInfo.Cpus }
            if ($vmInfo.MaxMem) { $vmAttrs['Proxmox.VMMaxMem']  = [string]$vmInfo.MaxMem }
            if ($vmInfo.MaxDisk){ $vmAttrs['Proxmox.VMMaxDisk'] = [string]$vmInfo.MaxDisk }

            # Active monitor — DOWN if $.data.status does not contain 'running'
            # ComparisonList: AttributeType 1=String, ComparisonType 3=DoesNotContain
            $aParams = $activeBase.Clone()
            $aParams['RestApiUrl'] = $vmStatusUrl
            $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data']['status']`",`"AttributeType`":1,`"ComparisonType`":3,`"CompareValue`":`"running`"}]"
            $items += New-DiscoveredItem `
                -Name "Proxmox - VM ${vmName} Status" `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams $aParams `
                -UniqueKey "Proxmox:vm:${vmid}:active:status" `
                -Attributes $vmAttrs `
                -Tags @('proxmox', 'vm', $vmName, $(if ($vmIP) { $vmIP } else { 'no-ip' }), $vmNode)

            # Performance monitors — only validated metrics
            $validGuestKeys = if ($guestValidated.ContainsKey($vmid)) { $guestValidated[$vmid] } else { @($guestPerfDefs | ForEach-Object { $_.Key }) }
            foreach ($pm in $guestPerfDefs) {
                if ($validGuestKeys -notcontains $pm.Key) { continue }
                $pParams = $perfBase.Clone()
                $pParams['RestApiUrl']      = $vmStatusUrl
                $pParams['RestApiJsonPath'] = $pm.JsonPath
                $items += New-DiscoveredItem `
                    -Name "Proxmox - VM ${vmName} $($pm.Name)" `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams $pParams `
                    -UniqueKey "Proxmox:vm:${vmid}:perf:$($pm.Key)" `
                    -Attributes $vmAttrs `
                    -Tags @('proxmox', 'vm', $vmName, $(if ($vmIP) { $vmIP } else { 'no-ip' }), $vmNode)
            }
        }

        # --- Per-Container (LXC) items ---
        foreach ($ctid in @($ctMap.Keys | Sort-Object { [int]$_ })) {
            $ctInfo = $ctMap[$ctid]
            $ctName = if ($ctInfo.Name) { $ctInfo.Name } else { "ct-$ctid" }
            $ctIP   = $ctInfo.IP
            $ctNode = $ctInfo.Node
            $ctStatusUrl = "${apiBase}/nodes/${ctNode}/lxc/${ctid}/status/current"

            $ctAttrs = $baseAttrs.Clone()
            $ctAttrs['Proxmox.DeviceType'] = 'CT'
            $ctAttrs['Proxmox.VMID']       = [string]$ctid
            $ctAttrs['Proxmox.VMName']     = $ctName
            $ctAttrs['Proxmox.ParentNode'] = $ctNode
            $ctAttrs['Proxmox.VMStatus']   = $ctInfo.Status
            if ($ctIP)          { $ctAttrs['Proxmox.VMIP']      = $ctIP }
            if ($ctInfo.Cpus)   { $ctAttrs['Proxmox.VMCpus']    = [string]$ctInfo.Cpus }
            if ($ctInfo.MaxMem) { $ctAttrs['Proxmox.VMMaxMem']  = [string]$ctInfo.MaxMem }
            if ($ctInfo.MaxDisk){ $ctAttrs['Proxmox.VMMaxDisk'] = [string]$ctInfo.MaxDisk }

            # Active monitor — DOWN if $.data.status does not contain 'running'
            # ComparisonList: AttributeType 1=String, ComparisonType 3=DoesNotContain
            $aParams = $activeBase.Clone()
            $aParams['RestApiUrl'] = $ctStatusUrl
            $aParams['RestApiComparisonList'] = "[{`"JsonPathQuery`":`"['data']['status']`",`"AttributeType`":1,`"ComparisonType`":3,`"CompareValue`":`"running`"}]"
            $items += New-DiscoveredItem `
                -Name "Proxmox - CT ${ctName} Status" `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams $aParams `
                -UniqueKey "Proxmox:ct:${ctid}:active:status" `
                -Attributes $ctAttrs `
                -Tags @('proxmox', 'ct', $ctName, $(if ($ctIP) { $ctIP } else { 'no-ip' }), $ctNode)

            # Performance monitors — only validated metrics
            $validCtKeys = if ($guestValidated.ContainsKey($ctid)) { $guestValidated[$ctid] } else { @($guestPerfDefs | ForEach-Object { $_.Key }) }
            foreach ($pm in $guestPerfDefs) {
                if ($validCtKeys -notcontains $pm.Key) { continue }
                $pParams = $perfBase.Clone()
                $pParams['RestApiUrl']      = $ctStatusUrl
                $pParams['RestApiJsonPath'] = $pm.JsonPath
                $items += New-DiscoveredItem `
                    -Name "Proxmox - CT ${ctName} $($pm.Name)" `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams $pParams `
                    -UniqueKey "Proxmox:ct:${ctid}:perf:$($pm.Key)" `
                    -Attributes $ctAttrs `
                    -Tags @('proxmox', 'ct', $ctName, $(if ($ctIP) { $ctIP } else { 'no-ip' }), $ctNode)
            }
        }

        $tokenValue = $null; $ticketCookie = $null; $csrfToken = $null
        return $items
    }

# ==============================================================================
# Export-ProxmoxDashboardHtml
# ==============================================================================
function Export-ProxmoxDashboardHtml {
    <#
    .SYNOPSIS
        Generates a Proxmox dashboard HTML file from live cluster data.
    .DESCRIPTION
        Reads the Proxmox dashboard template, injects column definitions
        and row data as JSON, and writes the final HTML to OutputPath.
        Data should be pre-formatted (human-readable strings for CPU, RAM, etc.).
    .PARAMETER DashboardData
        Array of PSCustomObject rows — one per node or VM.
    .PARAMETER OutputPath
        File path for the generated HTML.
    .PARAMETER ReportTitle
        Dashboard title shown in header and browser tab.
    .PARAMETER TemplatePath
        Path to Proxmox-Dashboard-Template.html. Defaults to same directory.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$DashboardData,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$ReportTitle = 'Proxmox Dashboard',
        [string]$TemplatePath
    )

    if (-not $TemplatePath) {
        $TemplatePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'proxmox\Proxmox-Dashboard-Template.html'
    }
    if (-not (Test-Path $TemplatePath)) {
        Write-Error "Template not found: $TemplatePath"
        return
    }

    $titleMap = @{
        'Type'       = 'Type'
        'Name'       = 'Name'
        'Status'     = 'Status'
        'IPAddress'  = 'IP Address'
        'Node'       = 'Node'
        'CPU'        = 'CPU'
        'RAM'        = 'RAM'
        'Disk'       = 'Disk'
        'NetworkIn'  = 'Network In'
        'NetworkOut' = 'Network Out'
        'Uptime'     = 'Uptime'
        'Tags'       = 'Tags'
        'HAState'    = 'HA State'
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
        if ($prop.Name -eq 'Status') { $col.formatter = 'formatStatus' }
        if ($prop.Name -eq 'Type')   { $col.formatter = 'formatType' }
        $columns += $col
    }

    $columnsJson = $columns | ConvertTo-Json -Depth 5 -Compress
    # Force array wrapper even for a single item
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
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQU3P+5zCff13yt0Ev6AdDsoWzC
# gL6ggh+aMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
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
# gjcCARUwIwYJKoZIhvcNAQkEMRYEFFfMqVHGJKjo9I65pWG8hZ9zu5dcMA0GCSqG
# SIb3DQEBAQUABIICAOubqJ7rCyyOSqTzqAgKhlc0ABJjbBfbkLapQelzgHtsuSCY
# uHmMkuV+0zahlU1nWWi7Ee/mKeBsR3tVw3nWAKXPNIAKsz5j+h4idjYw7Qc3F6Y7
# lGrs8KvlYmNAJsR5rp0kNw4Qi/CQVJAUBSmQ4/2qzLeYlPtAUUcTViIUHHdePnPR
# NBO33G1hbnSodkTjcrDrkV7oyniQ1P6a8t+eH8ggj2Q1KQLbuPpMwccKjnrZJdVc
# x1yvitA+wr58zxyT3EelBoQKyU+kIbhMqUSWbMQTHXiT6b4fhWadLhFlOh//PWeL
# OQd8uEv2I/JJrkslh2Gz7mvU7uIsd/UcabgPl9OdWWZd8Gj3MvPqv9a2v7mHxNxN
# b7LSvqec7jZh+NgVFrOtxXjbyQhRr2yvy65kQ9fToL9tFzEs7UHu8UsY9Vqsaf8f
# K8joL/Cmm1W0/OE0G4dJ7rErBH08oMWYDbYhHXyceo2Gp6EPZZKWS1D+Vbuo5Qt5
# zf5J3lvaIjnufTfopTxqET3BcQtHO9fhsiBgZd+I7zYSA5FhamSULs2JDUzFYBLt
# KkmOrl6S+8klFlXuV13xtPmCbHT20tg7q8FD2CR7djKTXBn2TGA2o4PW6WKrSinf
# GTEif6T8ZhNRtydWWtKvERvkjS38BAZfRmdb/c1HEO01fE4D3apr6PVfo7gSoYID
# JjCCAyIGCSqGSIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+
# RU7bww+P+ZIYNTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG
# 9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTEyMzIxMjYzN1owLwYJKoZIhvcNAQkE
# MSIEIM+OPYLt63rZp6FAXz/jApQvKjaWqXD6ui2UzwftKEAzMA0GCSqGSIb3DQEB
# AQUABIICAIfgv1C4G1ZE2gIQq3MUd31cEMnJYESxFQoBX/rFMC5LDWIi+LWMvahA
# nUv11bjpIZmCOsinPQk/oQ7HnVQDveGoSByJk9a9sEVtT2UQA8RgSgHmXoqwiFc0
# 8k80WSAwew8nqgnZsuFXlbetumI+9mxmqMgxf52uNhY212k6E3PJzUPLbcPndeky
# xc+utZ/tQos7relaR6ds2hF3bKrU0FG3bAt1iOgHdmOQmLfZ71wwZIFpXkbG5wSy
# sGslOR6t/72vjl0ai3MVyfkWwSr1uuFNfn66DeVxJdS6no6MopEYHpdvGaFEMyJ1
# gQ3M9+REvABxr6E/kKDAsHfifRULnLxD+NpItsnJQ7BYF/UeLdcWcLe8A/xffbr2
# gZgXnEiq1FJdMJdAU3NQBckJsnn8LL7FUe8ndF/F0x7GV4VhVQKudUrolCtIZFYC
# abUR4vV3cpmSqQ/kuaITeMz63GtJTsmrhU5a7Fd2Urvpb11PfkRZ/AMemXDK6kAx
# pPWgNYcEtqlkqz+O+X0PijUr0s23zG1JMymJnEizKD2EHdKcOAJmq2MOC1vqKhUp
# rG0ZMkyt3549dOdozXBSNt1XZh+R0CBtpWaUb0EhlC/zh15w9aQbMK2VbCNkBBPx
# OYkftDjUSPIHCXNX0yTsnhMWcSwZ+j79KcDSjWfYKie6UTQ19V88
# SIG # End signature block
