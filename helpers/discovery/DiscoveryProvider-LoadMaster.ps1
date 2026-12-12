<#
.SYNOPSIS
    Kemp LoadMaster discovery provider for infrastructure monitoring.

.DESCRIPTION
    Registers a LoadMaster discovery provider that queries the LoadMaster
    RESTful APIv2 to discover the appliance, virtual services, sub-virtual
    services, and real servers, then builds a monitor plan suitable for
    WhatsUp Gold or standalone use.

    Hierarchy:
      LoadMaster (appliance)
        +-- Virtual Service (VS)
              +-- Sub-Virtual Service (SubVS)
              +-- Real Server (RS)

    Appliance active monitors check HTTP responses. VS, SubVS, and real-server
    plans use REST JSONPath Down conditions. AssignmentEnabled records the
    desired assignment state for Up, Down, Disabled, and Unchecked services.
    The appliance item carries HealthInventoryIssueCount and JSON-encoded
    HealthInventoryIssues for detected inventory problems; zero issues does
    not by itself prove a complete inventory.
    WUG push remains blocked; already managed assignments can be reconciled.

    Performance Monitors (stats over time):
      - Appliance: CPU, Memory, TotalConns, ActiveConns, TPS, SSL_TPS, BytesPerSec
      - VS: ActiveConns, ConnsPerSec, TotalConns, TotalBytes, BytesRead, BytesWritten
      - RS: ActiveConns, Conns, Bytes, Pkts

    Authentication:
      - API Key for standalone discovery (not safe for WUG monitor URLs)
      - Basic Auth (bal:password)

    Prerequisites:
      1. LoadMaster API enabled (Certificates & Security > Remote Access)
      2. API key generated OR valid bal credentials

    API Reference:
      https://loadmasterapiv2.docs.progress.com/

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

$wugApiResponsePath = Join-Path $PSScriptRoot '..\..\functions\Get-WUGAPIResponse.ps1'
if (Test-Path $wugApiResponsePath) { . $wugApiResponsePath }

function Get-LoadMasterDevicePlan {
    <#
    .SYNOPSIS
        Groups LoadMaster monitors into separate, stable WUG device identities.
    .DESCRIPTION
        This is a read-only plan. Shared addresses do not merge services, and
        proposed ownership markers do not claim or change existing WUG devices.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][PSCustomObject[]]$Plan)

    $devices = [ordered]@{}
    $seenItems = @{}
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        foreach ($item in $Plan) {
            $attrs = $item.Attributes
            if ($item.ProviderName -ne 'LoadMaster' -or $attrs -isnot [System.Collections.IDictionary] -or
                $item.MonitorType -ne 'RestApi' -or $item.ItemType -notin @('ActiveMonitor', 'PerformanceMonitor')) {
                throw 'The device plan contains an unsupported or non-LoadMaster item.'
            }
            $hostName = [string]$attrs['LoadMaster.ApiHost']
            $port = 0
            if ($hostName -notmatch '^[A-Za-z0-9._:-]+$' -or $item.DeviceIP -ine $hostName -or
                -not [int]::TryParse([string]$attrs['LoadMaster.ApiPort'], [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
                throw 'The device plan contains an invalid appliance host or port.'
            }
            $scope = "LM:$($hostName.ToLowerInvariant()):${port}"
            $type = [string]$attrs['LoadMaster.DeviceType']
            $index = 0; $parent = 0
            switch ($type) {
                'Appliance' {
                    $suffix = 'appliance'; $activeKey = 'health'; $perfPrefix = 'sys:'
                    $address = $hostName; $label = 'Appliance'
                }
                'VirtualService' {
                    if (-not [int]::TryParse([string]$attrs['LoadMaster.VSIndex'], [ref]$index) -or $index -lt 0) { throw 'Invalid virtual-service index.' }
                    $suffix = "vs:$index"; $activeKey = "vs:$index"; $perfPrefix = "vs:${index}:"
                    $address = [string]$attrs['LoadMaster.VSAddress']; $label = "VS $index"
                }
                'SubVirtualService' {
                    if (-not [int]::TryParse([string]$attrs['LoadMaster.VSIndex'], [ref]$index) -or $index -lt 0) { throw 'Invalid subservice index.' }
                    $suffix = "subvs:$index"; $activeKey = "subvs:$index"; $perfPrefix = "subvs:${index}:"
                    $address = $hostName; $label = "SubVS $index"
                }
                'RealServer' {
                    if (-not [int]::TryParse([string]$attrs['LoadMaster.ParentVSIndex'], [ref]$parent) -or $parent -lt 0 -or
                        -not [int]::TryParse([string]$attrs['LoadMaster.RSIndex'], [ref]$index) -or $index -lt 0) { throw 'Invalid real-server identity.' }
                    $suffix = "rs:${parent}:$index"; $activeKey = "rs:${parent}:$index"; $perfPrefix = "rs:${parent}:${index}:"
                    $address = [string]$attrs['LoadMaster.RSAddress']; $label = "RS ${parent}:$index"
                }
                default { throw "Unsupported LoadMaster device type '$type'." }
            }
            if ([string]::IsNullOrWhiteSpace($address)) { throw "LoadMaster $label has no device address." }
            $uniqueKey = [string]$item.UniqueKey
            $validKey = if ($item.ItemType -eq 'ActiveMonitor') {
                $uniqueKey -ieq "${scope}:active:${activeKey}"
            }
            else {
                $prefix = "${scope}:perf:${perfPrefix}"
                $uniqueKey.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -and $uniqueKey.Length -gt $prefix.Length
            }
            if (-not $validKey -or $seenItems.ContainsKey($uniqueKey)) {
                throw "LoadMaster monitor '$($item.Name)' has an invalid or duplicate identity."
            }
            $seenItems[$uniqueKey] = $true
            $identity = "${scope}:device:${suffix}"
            if (-not $devices.Contains($identity)) {
                $hash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($identity.ToLowerInvariant()))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
                $hostLabel = $hostName.ToLowerInvariant()
                if ($hostLabel.Length -gt 24) { $hostLabel = $hostLabel.Substring(0, 24) }
                $devices[$identity] = [pscustomobject]@{
                    Identity = $identity; DeviceType = $type; Address = $address
                    WUGName = "LM $label [${hostLabel}:${port}/$hash]"
                    OwnershipMarker = "WUGDiscovery.LoadMaster/v1/$hash"
                    Items = [System.Collections.Generic.List[object]]::new()
                }
            }
            $device = $devices[$identity]
            if ($device.DeviceType -ne $type -or $device.Address -ine $address) {
                throw "LoadMaster device '$identity' has conflicting attributes."
            }
            $device.Items.Add($item)
        }
    }
    finally { $sha.Dispose() }
    return @($devices.Values)
}

function Get-LoadMasterWUGDeviceMatches {
    <#
    .SYNOPSIS
        Read-only matching of proposed devices against accessible WUG devices.
    .DESCRIPTION
        Checks both name and ownership marker across the accessible device inventory.
        Missing matches do not authorize creation or establish inventory completeness.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][PSCustomObject[]]$DevicePlan)

    Get-WUGDiscoveryOwnedDeviceMatches -DevicePlan $DevicePlan `
        -AttributeName 'DiscoveryHelper.LoadMaster.Identity' -MarkerPrefix 'WUGDiscovery.LoadMaster/v1/'
}

function Assert-LoadMasterWUGProvisionPlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][PSCustomObject[]]$Plan,
        [Parameter(Mandatory = $true)][hashtable]$CredentialIdByScope
    )

    $devicePlan = @(Get-LoadMasterDevicePlan -Plan $Plan)
    $appliances = @{}
    $serviceKeys = @{}
    $names = @{}
    foreach ($item in $Plan) {
        $attrs = $item.Attributes
        $scope = "LM:$($attrs['LoadMaster.ApiHost']):$($attrs['LoadMaster.ApiPort'])"
        $credentialId = 0
        if (-not $CredentialIdByScope.ContainsKey($scope) -or
            -not [int]::TryParse([string]$CredentialIdByScope[$scope], [ref]$credentialId) -or $credentialId -le 0) {
            throw "A positive WUG REST credential ID is required for '$scope'."
        }
        $nameKey = "$($item.ItemType):$($item.Name)"
        if ([string]::IsNullOrWhiteSpace([string]$item.Name) -or $names.ContainsKey($nameKey)) {
            throw "LoadMaster monitor name '$($item.Name)' is missing or duplicated."
        }
        $names[$nameKey] = $true
        $params = $item.MonitorParams
        if ($params -isnot [hashtable]) { throw "LoadMaster monitor '$($item.Name)' has invalid parameters." }
        $baseUrl = "https://$($attrs['LoadMaster.ApiHost']):$($attrs['LoadMaster.ApiPort'])/accessv2?cmd="
        $expectedUrl = "${baseUrl}stats"
        if ($item.ItemType -eq 'ActiveMonitor' -and $item.UniqueKey -notmatch ':active:health$') {
            if ($item.UniqueKey -notmatch ':active:(vs|subvs|rs):(\d+)') { throw 'Invalid LoadMaster health identity.' }
            $expectedUrl = "${baseUrl}showvs&vs=$($Matches[2])"
            $marker = Get-LoadMasterHealthAssignmentMarker -UniqueKey $item.UniqueKey
            if ($item.AssignmentComment -cne $marker -or $item.AssignmentEnabled -isnot [bool] -or
                $item.ObservedHealthStatus -notin @('Up', 'Down', 'Disabled', 'Unchecked') -or
                $item.AssignmentEnabled -ne ($item.ObservedHealthStatus -in @('Up', 'Down'))) {
                throw "LoadMaster health monitor '$($item.Name)' has an invalid desired state or marker."
            }
            if (-not $serviceKeys.ContainsKey($scope)) {
                $serviceKeys[$scope] = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            }
            if (-not $serviceKeys[$scope].Add([string]$item.UniqueKey)) { throw 'Duplicate LoadMaster health identity.' }
        }
        elseif ($item.ItemType -eq 'ActiveMonitor') {
            if ($appliances.ContainsKey($scope)) { throw "Duplicate LoadMaster appliance for '$scope'." }
            if ($item.AssignmentEnabled -isnot [bool] -or -not $item.AssignmentEnabled -or
                $item.ObservedHealthStatus -cne 'Up' -or
                $item.AssignmentComment -cne (Get-LoadMasterHealthAssignmentMarker -UniqueKey $item.UniqueKey)) {
                throw "LoadMaster appliance '$scope' has an invalid desired state or marker."
            }
            $appliances[$scope] = $item
        }
        $anonymous = if ($item.ItemType -eq 'ActiveMonitor') { $params.RestApiUseAnonymous } else { $params.RestApiUseAnonymousAccess }
        $method = if ($item.ItemType -eq 'ActiveMonitor') { $params.RestApiMethod } else { $params.RestApiHttpMethod }
        if ($params.RestApiUrl -cne $expectedUrl -or $anonymous -cne '0' -or
            $method -cne 'GET' -or $params.RestApiCustomHeader -or
            ($item.ItemType -eq 'PerformanceMonitor' -and [string]::IsNullOrWhiteSpace([string]$params.RestApiJsonPath))) {
            throw "LoadMaster monitor '$($item.Name)' is not a supported credential-backed REST monitor."
        }
        if ($item.ItemType -eq 'ActiveMonitor') {
            if ($params.RestApiDownIfResponseCodeIsIn -cne '[400,401,403,404,500,502,503]') {
                throw "LoadMaster monitor '$($item.Name)' has unexpected HTTP error handling."
            }
            if ($item.UniqueKey -match ':active:health$') {
                if ($params.RestApiComparisonList -cne '[]') { throw 'The appliance health monitor has unexpected comparisons.' }
            }
            else {
                try {
                    $parsedComparisons = ConvertFrom-Json -InputObject $params.RestApiComparisonList -ErrorAction Stop
                    $comparisons = @($parsedComparisons | Where-Object { $null -ne $_ })
                }
                catch { throw "LoadMaster monitor '$($item.Name)' has invalid comparisons." }
                if ($comparisons.Count -ne 1 -or $comparisons[0].AttributeType -ne 1 -or
                    $comparisons[0].ComparisonType -ne 2 -or $comparisons[0].CompareValue -cne 'Down' -or
                    @($comparisons[0].PSObject.Properties).Count -ne 4) {
                    throw "LoadMaster health monitor '$($item.Name)' does not use a Down-only comparison."
                }
                $path = [string]$comparisons[0].JsonPathQuery
                if ($attrs['LoadMaster.DeviceType'] -eq 'RealServer') {
                    $parent = [regex]::Escape([string]$attrs['LoadMaster.ParentVSIndex'])
                    $index = [regex]::Escape([string]$attrs['LoadMaster.RSIndex'])
                    $pattern = '^\$\.Rs\[\?\(@\.VSIndex == (?:{0}|''{0}'') && @\.RsIndex == (?:{1}|''{1}'')\)\]\.Status$' -f $parent, $index
                    if ($path -inotmatch $pattern) { throw "LoadMaster health monitor '$($item.Name)' has an invalid real-server selector." }
                }
                elseif ($path -cne "['Status']") { throw "LoadMaster health monitor '$($item.Name)' has an invalid status selector." }
            }
        }
        $allowed = if ($item.ItemType -eq 'ActiveMonitor') {
            @('RestApiUrl', 'RestApiMethod', 'RestApiTimeoutMs', 'RestApiIgnoreCertErrors', 'RestApiUseAnonymous', 'RestApiDownIfResponseCodeIsIn', 'RestApiComparisonList')
        } else {
            @('RestApiUrl', 'RestApiJsonPath', 'RestApiHttpMethod', 'RestApiHttpTimeoutMs', 'RestApiIgnoreCertErrors', 'RestApiUseAnonymousAccess')
        }
        foreach ($key in $params.Keys) {
            if ($key -notin $allowed) { throw "Unsupported LoadMaster monitor parameter '$key'." }
        }
    }
    if (-not $appliances.Count -or $appliances.Count -ne $CredentialIdByScope.Count) {
        throw 'LoadMaster appliance inventory and credential scopes do not match.'
    }
    foreach ($scope in $appliances.Keys) {
        $appliance = $appliances[$scope]
        $observed = [DateTimeOffset]::MinValue
        if ($appliance.HealthInventoryIssueCount -isnot [int] -or $appliance.HealthInventoryIssueCount -ne 0 -or
            $appliance.HealthInventoryIssues -cne '[]' -or
            -not [DateTimeOffset]::TryParseExact([string]$appliance.HealthInventoryObservedAtUtc, 'o',
                [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$observed) -or
            $observed.Offset -ne [TimeSpan]::Zero) {
            throw "LoadMaster inventory for '$scope' is invalid or has reported issues."
        }
        $age = [DateTimeOffset]::UtcNow - $observed
        if ($age.TotalSeconds -lt 0 -or $age.TotalSeconds -gt 300) { throw "LoadMaster inventory for '$scope' is stale." }
        try { $keys = ConvertFrom-Json -InputObject $appliance.HealthInventoryServiceKeys -ErrorAction Stop }
        catch { throw "LoadMaster inventory for '$scope' has invalid service identities." }
        if ($keys -isnot [array]) { throw "LoadMaster inventory for '$scope' has invalid service identities." }
        $expected = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        if ($serviceKeys.ContainsKey($scope)) { $expected = $serviceKeys[$scope] }
        if ($keys.Count -ne $expected.Count) { throw "LoadMaster inventory for '$scope' does not match the health plan." }
        foreach ($key in $keys) {
            if ($key -isnot [string] -or -not $expected.Remove($key)) { throw "LoadMaster inventory for '$scope' has unexpected service identities." }
        }
        if ($expected.Count) { throw "LoadMaster inventory for '$scope' is missing service identities." }
    }
    return $devicePlan
}

function Sync-LoadMasterWUGMonitorLibrary {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][PSCustomObject[]]$Plan,
        [Parameter(Mandatory = $true)][hashtable]$CredentialIdByScope
    )

    $null = @(Assert-LoadMasterWUGProvisionPlan -Plan $Plan -CredentialIdByScope $CredentialIdByScope)
    $maps = @{
        ActiveMonitor = Get-WUGMonitorLibraryMap -Type active -AsObject -RejectDuplicateNames
        PerformanceMonitor = Get-WUGMonitorLibraryMap -Type performance -AsObject -RejectDuplicateNames
    }
    foreach ($item in $Plan) {
        $map = $maps[$item.ItemType]
        if ($map.ContainsKey($item.Name)) {
            if ($map[$item.Name].name -cne $item.Name) { throw "WUG monitor '$($item.Name)' has a conflicting name." }
            Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $map[$item.Name]
        }
    }
    $null = @(Assert-LoadMasterWUGProvisionPlan -Plan $Plan -CredentialIdByScope $CredentialIdByScope)
    $created = 0; $planned = 0
    try {
        foreach ($item in $Plan) {
            if ($maps[$item.ItemType].ContainsKey($item.Name)) { continue }
            if (-not $PSCmdlet.ShouldProcess($item.Name, 'Create LoadMaster REST monitor')) { $planned++; continue }
            $splat = @{ Type = 'RestApi'; Name = $item.Name; Confirm = $false; ErrorAction = 'Stop' }
            foreach ($key in $item.MonitorParams.Keys) { $splat[$key] = $item.MonitorParams[$key] }
            if ($item.ItemType -eq 'ActiveMonitor') { $id = Add-WUGActiveMonitor @splat }
            else {
                $result = Add-WUGPerformanceMonitor @splat
                if (-not $result -or $result.Success -ne $true -or $result.MonitorName -cne $item.Name) {
                    throw "WUG did not confirm creation of monitor '$($item.Name)'."
                }
                $id = $result.MonitorId
            }
            $numericId = 0
            if (-not [int]::TryParse([string]$id, [ref]$numericId) -or $numericId -le 0) {
                throw "WUG did not confirm creation of monitor '$($item.Name)'."
            }
            $created++
        }
        if ($planned) { return [pscustomobject]@{ Maps = $maps; Created = $created; Planned = $planned } }
        $maps = @{
            ActiveMonitor = Get-WUGMonitorLibraryMap -Type active -AsObject -RejectDuplicateNames
            PerformanceMonitor = Get-WUGMonitorLibraryMap -Type performance -AsObject -RejectDuplicateNames
        }
        foreach ($item in $Plan) {
            $map = $maps[$item.ItemType]
            if (-not $map.ContainsKey($item.Name) -or $map[$item.Name].name -cne $item.Name) {
                throw "WUG monitor '$($item.Name)' is missing after library synchronization."
            }
            Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $map[$item.Name]
        }
    }
    catch { throw "LoadMaster monitor synchronization stopped after $created confirmed creations; WUG may be partially changed. $($_.Exception.Message)" }
    return [pscustomobject]@{ Maps = $maps; Created = $created; Planned = 0 }
}

function Assert-LoadMasterProvisionPlanUnchanged {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][PSCustomObject[]]$OriginalPlan,
        [Parameter(Mandatory = $true)][PSCustomObject[]]$FreshPlan,
        [Parameter(Mandatory = $true)][hashtable]$CredentialIdByScope
    )
    $freshDevices = @(Assert-LoadMasterWUGProvisionPlan -Plan $FreshPlan -CredentialIdByScope $CredentialIdByScope)
    $oldDevices = @(Get-LoadMasterDevicePlan -Plan $OriginalPlan)
    if ($FreshPlan.Count -ne $OriginalPlan.Count -or $freshDevices.Count -ne $oldDevices.Count) {
        throw 'LoadMaster inventory changed during provisioning; rerun discovery before enabling health assignments.'
    }
    $original = @{}
    foreach ($item in $OriginalPlan) { $original[$item.UniqueKey] = $item }
    foreach ($item in $FreshPlan) {
        if (-not $original.ContainsKey($item.UniqueKey)) { throw 'LoadMaster monitor identities changed during provisioning.' }
        $previous = $original[$item.UniqueKey]
        if ($previous.Name -cne $item.Name -or $previous.ItemType -ne $item.ItemType -or
            $previous.MonitorParams.Count -ne $item.MonitorParams.Count) {
            throw "LoadMaster monitor '$($item.UniqueKey)' changed during provisioning."
        }
        foreach ($key in $item.MonitorParams.Keys) {
            if (-not $previous.MonitorParams.ContainsKey($key) -or
                [string]$previous.MonitorParams[$key] -cne [string]$item.MonitorParams[$key]) {
                throw "LoadMaster monitor '$($item.UniqueKey)' changed during provisioning."
            }
        }
    }
    $byIdentity = @{}
    foreach ($device in $oldDevices) { $byIdentity[$device.Identity] = $device }
    foreach ($device in $freshDevices) {
        if (-not $byIdentity.ContainsKey($device.Identity) -or
            $byIdentity[$device.Identity].Address -ine $device.Address -or
            $byIdentity[$device.Identity].WUGName -cne $device.WUGName -or
            $byIdentity[$device.Identity].OwnershipMarker -cne $device.OwnershipMarker) {
            throw "LoadMaster device '$($device.Identity)' changed during provisioning."
        }
    }
}

function Invoke-LoadMasterWUGProvision {
    <#
    .SYNOPSIS
        Provisions credential-backed LoadMaster monitors and owned devices.
    .DESCRIPTION
        Active assignments are initially disabled. A fresh health reconciliation
        is required before service assignments are enabled. A failed operation
        may leave confirmed resources in WUG; rerun after resolving the error.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][PSCustomObject[]]$Plan,
        [Parameter(Mandatory = $true)][hashtable]$CredentialIdByScope,
        [scriptblock]$RefreshPlan
    )

    function Get-LoadMasterAssignments {
        param([int]$DeviceId)
        $entries = [System.Collections.Generic.List[object]]::new()
        $pageId = $null; $seen = @{}
        do {
            $uri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$DeviceId/monitors/-?view=status&type=all&enabledOnly=false&limit=250"
            if ($pageId) { $uri += '&pageId=' + [uri]::EscapeDataString($pageId) }
            $response = Get-WUGAPIResponse -Uri $uri -Method GET -MaxRetries 0 -ErrorAction Stop
            if (-not $response -or $response.success -eq $false -or
                @($response.errors | Where-Object { $_ }).Count -or $response.data -isnot [array] -or
                -not $response.paging -or -not $response.paging.PSObject.Properties['size'] -or
                $response.paging.size -ne @($response.data).Count) {
                throw "WUG returned an incomplete assignment page for device $DeviceId."
            }
            foreach ($entry in $response.data) {
                $id = 0; $monitorId = 0
                if (-not $entry -or -not [int]::TryParse([string]$entry.id, [ref]$id) -or $id -le 0 -or
                    -not [int]::TryParse([string]$entry.monitorTypeId, [ref]$monitorId) -or $monitorId -le 0) {
                    throw "WUG returned an invalid assignment for device $DeviceId."
                }
                $entries.Add($entry)
            }
            $pageId = [string]$response.paging.nextPageId
            if ($pageId) {
                if ($seen.ContainsKey($pageId) -or $seen.Count -ge 100) { throw "WUG assignment pagination repeated for device $DeviceId." }
                $seen[$pageId] = $true
            }
        } while ($pageId)
        return $entries.ToArray()
    }

    function Assert-LoadMasterDeviceCredential {
        param([int]$DeviceId, [int]$CredentialId)
        $response = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$DeviceId/credentials/-?type=restapi&view=basic" -Method GET -MaxRetries 0 -ErrorAction Stop
        if (-not $response -or $response.success -eq $false -or @($response.errors | Where-Object { $_ }).Count -or
            $response.data -isnot [array] -or @($response.data).Count -ne 1 -or
            [string]$response.data[0].id -ne [string]$CredentialId) {
            throw "WUG device $DeviceId does not have the expected REST credential."
        }
    }

    $devicePlan = @(Assert-LoadMasterWUGProvisionPlan -Plan $Plan -CredentialIdByScope $CredentialIdByScope)
    foreach ($scope in $CredentialIdByScope.Keys) {
        $id = [int]$CredentialIdByScope[$scope]
        $credential = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/credentials/$id`?view=basic" -Method GET -MaxRetries 0 -ErrorAction Stop
        if (-not $credential -or $credential.success -eq $false -or @($credential.errors | Where-Object { $_ }).Count -or
            -not $credential.data -or [string]$credential.data.id -ne [string]$id -or
            $credential.data.type -ne 'rest api') {
            throw "WUG credential $id for '$scope' is not a verified REST credential."
        }
    }
    $matches = @(Get-LoadMasterWUGDeviceMatches -DevicePlan $devicePlan)
    $matchByIdentity = @{}
    foreach ($match in $matches) { $matchByIdentity[$match.Identity] = $match }
    $libraries = @{
        ActiveMonitor = Get-WUGMonitorLibraryMap -Type active -AsObject -RejectDuplicateNames
        PerformanceMonitor = Get-WUGMonitorLibraryMap -Type performance -AsObject -RejectDuplicateNames
    }
    foreach ($item in $Plan) {
        $map = $libraries[$item.ItemType]
        if ($map.ContainsKey($item.Name)) {
            if ($map[$item.Name].name -cne $item.Name) { throw "WUG monitor '$($item.Name)' has a conflicting name." }
            Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $map[$item.Name]
        }
    }
    $expectedMarkers = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $scopeHashes = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    foreach ($device in $devicePlan) {
        $match = $matchByIdentity[$device.Identity]
        $scope = $device.Identity.Substring(0, $device.Identity.LastIndexOf(':device:', [StringComparison]::OrdinalIgnoreCase))
        $scopeMarker = Get-LoadMasterHealthAssignmentMarker -UniqueKey "${scope}:active:vs:0"
        $null = $scopeHashes.Add($scopeMarker.Split('/')[2])
        foreach ($item in $device.Items) {
            if ($item.ItemType -eq 'ActiveMonitor') {
                $marker = Get-LoadMasterHealthAssignmentMarker -UniqueKey $item.UniqueKey
                $stem = $marker.Substring(0, $marker.LastIndexOf('/'))
                if ($expectedMarkers.ContainsKey($stem)) { throw 'Duplicate planned LoadMaster assignment marker.' }
                $expectedMarkers.Add($stem, @{ Item = $item; Match = $match })
            }
        }
        if ($match.Match -eq 'Existing') {
            Assert-LoadMasterDeviceCredential -DeviceId $match.DeviceId -CredentialId ([int]$CredentialIdByScope[$scope])
            $assignments = @(Get-LoadMasterAssignments -DeviceId $match.DeviceId)
            foreach ($item in $device.Items) {
                $type = if ($item.ItemType -eq 'ActiveMonitor') { 'active' } else { 'performance' }
                $map = $libraries[$item.ItemType]
                $monitor = if ($map.ContainsKey($item.Name)) { $map[$item.Name] } else { $null }
                $monitorId = if ($monitor.id) { $monitor.id } else { $monitor.monitorId }
                $assigned = @($assignments | Where-Object {
                    $_.type -eq $type -and ($_.monitorTypeName -ieq $item.Name -or
                        ($monitorId -and [string]$_.monitorTypeId -eq [string]$monitorId))
                })
                if ($assigned.Count -gt 1) { throw "Duplicate WUG assignments for '$($item.Name)' on device $($match.DeviceId)." }
                if ($assigned.Count) {
                    $comment = if ($type -eq 'active') { Get-LoadMasterHealthAssignmentMarker -UniqueKey $item.UniqueKey } else { $null }
                    if (-not $monitor -or [string]$assigned[0].monitorTypeId -ne [string]$monitorId -or
                        $assigned[0].monitorTypeName -cne $item.Name -or
                        ($type -eq 'active' -and ($assigned[0].enabled -isnot [bool] -or
                            ($assigned[0].active.comment -cne $comment -and
                                $assigned[0].active.comment -cne ($comment -replace '/managed$', '/optout'))))) {
                        throw "Unowned or conflicting assignment for '$($item.Name)' on device $($match.DeviceId)."
                    }
                }
            }
        }
    }
    $seenMarkers = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    $pageId = $null; $seenPages = @{}
    do {
        $uri = "$($global:WhatsUpServerBaseURI)/api/v1/monitors/-/assignments/-?type=active&view=status&deviceView=id&limit=250"
        if ($pageId) { $uri += '&pageId=' + [uri]::EscapeDataString($pageId) }
        $response = Get-WUGAPIResponse -Uri $uri -Method GET -MaxRetries 0 -ErrorAction Stop
        if (-not $response -or $response.success -eq $false -or @($response.errors | Where-Object { $_ }).Count -or
            $response.data -isnot [array] -or -not $response.paging -or
            -not $response.paging.PSObject.Properties['size'] -or $response.paging.size -ne @($response.data).Count) {
            throw 'WUG returned an incomplete global active assignment page.'
        }
        foreach ($assignment in $response.data) {
            $comment = [string]$assignment.active.comment
            if (-not $comment.StartsWith('WUGDiscovery.LM/v1/', [StringComparison]::Ordinal)) { continue }
            if ($comment -cnotmatch '^WUGDiscovery\.LM/v1/([A-Za-z0-9_-]{43})/([A-Za-z0-9_-]{43})/(managed|optout)$') {
                throw 'WUG contains a malformed LoadMaster assignment marker.'
            }
            if (-not $scopeHashes.Contains($Matches[1])) { continue }
            $stem = $comment.Substring(0, $comment.LastIndexOf('/'))
            if (-not $expectedMarkers.ContainsKey($stem) -or -not $seenMarkers.Add($stem)) {
                throw 'WUG contains an obsolete or duplicate managed LoadMaster health assignment.'
            }
            $expected = $expectedMarkers[$stem]
            if ($expected.Match.Match -ne 'Existing' -or
                [string]$assignment.device.id -ne [string]$expected.Match.DeviceId -or
                $assignment.monitorTypeName -cne $expected.Item.Name) {
                throw "A managed LoadMaster health assignment is on the wrong device or monitor."
            }
        }
        $pageId = [string]$response.paging.nextPageId
        if ($pageId) {
            if ($seenPages.ContainsKey($pageId) -or $seenPages.Count -ge 100) { throw 'WUG global assignment pagination repeated.' }
            $seenPages[$pageId] = $true
        }
    } while ($pageId)
    if ($RefreshPlan) {
        $refreshed = @(& $RefreshPlan)
        Assert-LoadMasterProvisionPlanUnchanged -OriginalPlan $Plan -FreshPlan $refreshed -CredentialIdByScope $CredentialIdByScope
        $Plan = $refreshed
    }
    $null = @(Assert-LoadMasterWUGProvisionPlan -Plan $Plan -CredentialIdByScope $CredentialIdByScope)
    if (-not $PSCmdlet.ShouldProcess('LoadMaster plan', 'Create or reuse WUG devices and monitors')) {
        return [pscustomobject]@{ Planned = $true; DevicesCreated = 0; AssignmentsCreated = 0 }
    }

    $createdDevices = 0; $createdAssignments = 0
    try {
        $library = Sync-LoadMasterWUGMonitorLibrary -Plan $Plan -CredentialIdByScope $CredentialIdByScope -Confirm:$false -ErrorAction Stop
        if ($library.Planned) { throw 'Monitor library synchronization was not completed.' }
        foreach ($device in $devicePlan) {
            $scope = $device.Identity.Substring(0, $device.Identity.LastIndexOf(':device:', [StringComparison]::OrdinalIgnoreCase))
            $credentialId = [int]$CredentialIdByScope[$scope]
            $match = $matchByIdentity[$device.Identity]
            if ($match.Match -eq 'Existing') {
                $deviceId = [int]$match.DeviceId
            }
            else {
                $recheck = Find-WUGDiscoveryDeviceMatch -Name $device.WUGName -Strict
                if ($recheck.LookupFailed -or $recheck.Found) {
                    throw "WUG device '$($device.WUGName)' appeared or could not be rechecked."
                }
                $created = Add-WUGDeviceTemplate -displayName $device.WUGName -DeviceAddress $device.Address `
                    -Hostname $device.WUGName -Attributes @(@{ name = 'DiscoveryHelper.LoadMaster.Identity'; value = $device.OwnershipMarker }) `
                    -NoDefaultActiveMonitor -Confirm:$false -ErrorAction Stop
                if (-not $created -or @($created.errors | Where-Object { $_ }).Count -or -not $created.idMap) {
                    throw "WUG did not confirm creation of '$($device.WUGName)'."
                }
                $found = Find-WUGDiscoveryDeviceMatch -Name $device.WUGName -Strict
                if ($found.LookupFailed -or -not $found.Found -or $found.Device.name -cne $device.WUGName -or
                    $found.Device.networkAddress -ine $device.Address) {
                    throw "WUG could not verify new device '$($device.WUGName)'."
                }
                $deviceId = [int]$found.Device.id
                if (@($created.idMap | Where-Object { [string]$_.resultId -eq [string]$deviceId }).Count -ne 1) {
                    throw "WUG did not map the new device '$($device.WUGName)' to its verified ID."
                }
                $attrs = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/attributes/-?names=DiscoveryHelper.LoadMaster.Identity&limit=250" -Method GET -MaxRetries 0 -ErrorAction Stop
                if (-not $attrs -or $attrs.success -eq $false -or @($attrs.errors | Where-Object { $_ }).Count -or
                    $attrs.data -isnot [array] -or $attrs.data.Count -ne 1 -or $attrs.paging.size -ne 1 -or
                    $attrs.paging.nextPageId -or $attrs.data[0].name -cne 'DiscoveryHelper.LoadMaster.Identity' -or
                    $attrs.data[0].value -cne $device.OwnershipMarker) {
                    throw "WUG did not persist the ownership marker for device $deviceId."
                }
                $createdDevices++
                $body = ConvertTo-Json -InputObject ([string]$credentialId) -Compress
                $assigned = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/credentials/-" -Method PUT -Body $body -MaxRetries 0 -ErrorAction Stop
                if (-not $assigned -or $assigned.success -eq $false -or
                    @($assigned.errors | Where-Object { $_ }).Count -or @($assigned.data.errors | Where-Object { $_ }).Count -or
                    $assigned.data.success -eq $false -or
                    ($null -ne $assigned.data.successful -and $assigned.data.successful -ne 1)) {
                    throw "WUG did not confirm the REST credential assignment for device $deviceId."
                }
                Assert-LoadMasterDeviceCredential -DeviceId $deviceId -CredentialId $credentialId
            }
            $existing = @(Get-LoadMasterAssignments -DeviceId $deviceId)
            foreach ($item in $device.Items) {
                $monitor = $library.Maps[$item.ItemType][$item.Name]
                $monitorId = if ($monitor.id) { [int]$monitor.id } else { [int]$monitor.monitorId }
                $type = if ($item.ItemType -eq 'ActiveMonitor') { 'active' } else { 'performance' }
                $matchesForItem = @($existing | Where-Object { $_.type -eq $type -and [string]$_.monitorTypeId -eq [string]$monitorId })
                if ($matchesForItem.Count -gt 1) { throw "Duplicate WUG assignments for '$($item.Name)' on device $deviceId." }
                $comment = if ($type -eq 'active') { Get-LoadMasterHealthAssignmentMarker -UniqueKey $item.UniqueKey } else { $null }
                if ($matchesForItem.Count) {
                    $entry = $matchesForItem[0]
                    if ($entry.monitorTypeName -cne $item.Name -or
                        ($type -eq 'active' -and $entry.active.comment -cne $comment -and
                            $entry.active.comment -cne ($comment -replace '/managed$', '/optout'))) {
                        throw "Unowned or conflicting assignment for '$($item.Name)' on device $deviceId."
                    }
                    continue
                }
                $body = @{ type = $type; monitorTypeId = [string]$monitorId; isGlobal = $true }
                if ($type -eq 'active') {
                    $body.enabled = $false
                    $body.active = @{ comment = $comment; pollingIntervalSeconds = 300 }
                }
                else {
                    $body.enabled = $true
                    $body.performance = @{ pollingIntervalMinutes = 10 }
                }
                $uri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/monitors/-"
                $response = Get-WUGAPIResponse -Uri $uri -Method POST -Body (ConvertTo-Json -InputObject $body -Depth 6 -Compress) -MaxRetries 0 -ErrorAction Stop
                if (-not $response -or $response.success -eq $false -or @($response.errors | Where-Object { $_ }).Count -or
                    @($response.data.errors | Where-Object { $_ }).Count -or $response.data.successful -ne 1) {
                    throw "WUG did not confirm assignment of '$($item.Name)' to device $deviceId."
                }
                $readback = @(Get-LoadMasterAssignments -DeviceId $deviceId | Where-Object { $_.type -eq $type -and [string]$_.monitorTypeId -eq [string]$monitorId })
                if ($readback.Count -ne 1 -or $readback[0].monitorTypeName -cne $item.Name -or
                    ($type -eq 'active' -and ($readback[0].enabled -ne $false -or $readback[0].active.comment -cne $comment))) {
                    $state = if ($readback.Count -eq 1) {
                        "nameMatches=$($readback[0].monitorTypeName -ceq $item.Name), enabled=$($readback[0].enabled), markerMatches=$($readback[0].active.comment -ceq $comment)"
                    } else { "matches=$($readback.Count)" }
                    throw "WUG did not persist assignment of '$($item.Name)' to device $deviceId ($state)."
                }
                $createdAssignments++
                $existing += $readback[0]
            }
        }
    }
    catch {
        throw "LoadMaster provisioning stopped after $createdDevices confirmed devices and $createdAssignments confirmed assignments; WUG may be partially changed. $($_.Exception.Message)"
    }
    return [pscustomobject]@{ Planned = $false; DevicesCreated = $createdDevices; AssignmentsCreated = $createdAssignments; MonitorsCreated = $library.Created }
}

function Get-LoadMasterHealthAssignmentMarker {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$UniqueKey,
        [switch]$OptOut
    )

    if ($UniqueKey -notmatch '^LM:.+:\d+:active:(health|vs:\d+|subvs:\d+|rs:\d+:\d+)$') {
        throw 'A valid LoadMaster service health unique key is required.'
    }
    $scope = $UniqueKey.Substring(0, $UniqueKey.LastIndexOf(':active:', [StringComparison]::OrdinalIgnoreCase))
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $scopeHash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($scope.ToLowerInvariant()))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
        $itemHash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($UniqueKey.ToLowerInvariant()))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
    }
    finally { $sha.Dispose() }
    $state = if ($OptOut) { 'optout' } else { 'managed' }
    return "WUGDiscovery.LM/v1/$scopeHash/$itemHash/$state"
}

function Set-LoadMasterHealthAssignmentOptOut {
    <#
    .SYNOPSIS
        Changes the opt-out marker on an already managed LoadMaster health assignment.
    .DESCRIPTION
        This does not claim an unmarked assignment or change its enabled state.
        Disabling a managed assignment directly is not a durable opt-out.
        WUG push provisioning remains blocked.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][ValidateRange(1, 2147483647)][int]$DeviceId,
        [Parameter(Mandatory = $true)][ValidateRange(1, 2147483647)][int]$AssignmentId,
        [Parameter(Mandatory = $true)][PSCustomObject]$PlanItem,
        [Parameter(Mandatory = $true)][bool]$OptOut
    )

    if (-not $global:WhatsUpServerBaseURI -or -not (Get-Command -Name 'Get-WUGAPIResponse' -ErrorAction SilentlyContinue)) {
        throw 'A WUG connection and Get-WUGAPIResponse are required.'
    }
    if ($PlanItem.ItemType -ne 'ActiveMonitor' -or $PlanItem.MonitorType -ne 'RestApi') {
        throw 'The plan item must be a LoadMaster REST active health monitor.'
    }
    $managed = Get-LoadMasterHealthAssignmentMarker -UniqueKey $PlanItem.UniqueKey
    $optedOut = Get-LoadMasterHealthAssignmentMarker -UniqueKey $PlanItem.UniqueKey -OptOut
    $desired = if ($OptOut) { $optedOut } else { $managed }
    $uri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$DeviceId/monitors/$AssignmentId"
    $response = Get-WUGAPIResponse -Uri "$uri`?view=status" -Method GET -MaxRetries 0 -ErrorAction Stop
    $assignment = $response.data
    $monitorId = 0
    if (-not $response -or $response.success -eq $false -or
        @($response.errors | Where-Object { $_ }).Count -or @($assignment.errors | Where-Object { $_ }).Count -or
        -not $assignment -or [string]$assignment.id -ne [string]$AssignmentId -or
        $assignment.type -ne 'active' -or
        $assignment.monitorTypeClassId -ne 'f0610672-d515-4268-bd21-ac5ebb1476ff' -or
        -not [int]::TryParse([string]$assignment.monitorTypeId, [ref]$monitorId) -or $monitorId -le 0 -or
        $assignment.enabled -isnot [bool] -or -not $assignment.active -or
        ($assignment.active.comment -cne $managed -and $assignment.active.comment -cne $optedOut)) {
        throw "Assignment $AssignmentId on device $DeviceId is not a verified managed LoadMaster health assignment."
    }
    if ($assignment.active.comment -ceq $desired) {
        return [pscustomobject]@{ DeviceId = $DeviceId; AssignmentId = $AssignmentId; OptOut = $OptOut; Changed = $false }
    }
    $enabled = $assignment.enabled
    $previousActive = @{}
    foreach ($property in $assignment.active.PSObject.Properties) {
        if ($property.Name -ne 'comment') { $previousActive[$property.Name] = ConvertTo-Json -InputObject $property.Value -Compress -Depth 10 }
    }
    if (-not $PSCmdlet.ShouldProcess("Device $DeviceId assignment $AssignmentId", "Set LoadMaster health opt-out to $OptOut")) {
        return [pscustomobject]@{ DeviceId = $DeviceId; AssignmentId = $AssignmentId; OptOut = ($assignment.active.comment -ceq $optedOut); Changed = $false }
    }
    $body = @{ active = @{ comment = $desired } } | ConvertTo-Json -Compress -Depth 3
    $update = Get-WUGAPIResponse -Uri $uri -Method PUT -Body $body -MaxRetries 0 -ErrorAction Stop
    if (-not $update -or $update.success -eq $false -or $update.data.success -eq $false -or
        ($null -ne $update.data.successful -and $update.data.successful -ne 1) -or
        @($update.errors | Where-Object { $_ }).Count -or @($update.data.errors | Where-Object { $_ }).Count) {
        throw "WUG did not confirm the opt-out update for assignment $AssignmentId."
    }
    $readback = Get-WUGAPIResponse -Uri "$uri`?view=status" -Method GET -MaxRetries 0 -ErrorAction Stop
    $actual = $readback.data
    if (-not $readback -or $readback.success -eq $false -or
        @($readback.errors | Where-Object { $_ }).Count -or @($actual.errors | Where-Object { $_ }).Count -or -not $actual -or
        [string]$actual.id -ne [string]$AssignmentId -or $actual.type -ne 'active' -or
        $actual.monitorTypeClassId -ne 'f0610672-d515-4268-bd21-ac5ebb1476ff' -or
        [string]$actual.monitorTypeId -ne [string]$monitorId -or
        $actual.enabled -isnot [bool] -or $actual.enabled -ne $enabled -or
        $actual.active.comment -cne $desired) {
        throw "WUG did not preserve the expected state for assignment $AssignmentId after the opt-out update."
    }
    $actualProperties = @($actual.active.PSObject.Properties | Where-Object { $_.Name -ne 'comment' })
    if ($actualProperties.Count -ne $previousActive.Count) {
        throw "WUG changed other active settings for assignment $AssignmentId during the opt-out update."
    }
    foreach ($property in $actualProperties) {
        if (-not $previousActive.ContainsKey($property.Name) -or
            (ConvertTo-Json -InputObject $property.Value -Compress -Depth 10) -cne $previousActive[$property.Name]) {
            throw "WUG changed other active settings for assignment $AssignmentId during the opt-out update."
        }
    }
    return [pscustomobject]@{ DeviceId = $DeviceId; AssignmentId = $AssignmentId; OptOut = $OptOut; Changed = $true }
}

function Sync-LoadMasterHealthAssignments {
    <#
    .SYNOPSIS
        Reconciles enablement of already managed LoadMaster REST health assignments.
    .DESCRIPTION
        Requires a fresh discovery plan, explicitly supplied REST credential IDs,
        and an existing owned assignment for every planned service. Refuses
        incomplete or ambiguous inventory before making changes. It never creates
        or claims assignments; LoadMaster push provisioning remains blocked.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][object[]]$Plan,
        [Parameter(Mandatory = $true)][hashtable]$CredentialIdByScope
    )

    if (-not $global:WhatsUpServerBaseURI -or -not (Get-Command -Name 'Get-WUGAPIResponse' -ErrorAction SilentlyContinue)) {
        throw 'A WUG connection and Get-WUGAPIResponse are required.'
    }
    if (@($Plan | Where-Object { $_.ProviderName -ne 'LoadMaster' -or
        ($_.ItemType -eq 'ActiveMonitor' -and $_.UniqueKey -notmatch '^LM:.+:\d+:active:(health|vs:\d+|subvs:\d+|rs:\d+:\d+)$') }).Count) {
        throw 'The plan contains an invalid or non-LoadMaster item.'
    }
    $scopes = @{}
    $scopeHashes = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::Ordinal)
    foreach ($appliance in @($Plan | Where-Object { $_.ProviderName -eq 'LoadMaster' -and $_.UniqueKey -match '^LM:.+:\d+:active:health$' })) {
        $scope = $appliance.UniqueKey.Substring(0, $appliance.UniqueKey.LastIndexOf(':active:', [StringComparison]::OrdinalIgnoreCase))
        $observed = [DateTimeOffset]::MinValue
        $age = [TimeSpan]::Zero
        if ($scopes.ContainsKey($scope) -or
            -not $appliance.PSObject.Properties['HealthInventoryIssueCount'] -or
            $appliance.HealthInventoryIssueCount -isnot [int] -or $appliance.HealthInventoryIssueCount -ne 0 -or
            $appliance.HealthInventoryIssues -cne '[]' -or
            -not [DateTimeOffset]::TryParseExact([string]$appliance.HealthInventoryObservedAtUtc, 'o',
                [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$observed) -or
            $observed.Offset -ne [TimeSpan]::Zero) {
            throw "LoadMaster inventory for '$scope' is incomplete or invalid."
        }
        $age = [DateTimeOffset]::UtcNow - $observed
        if ($age.TotalSeconds -lt 0 -or $age.TotalSeconds -gt 300) {
            throw "LoadMaster inventory for '$scope' is stale or has a future timestamp."
        }
        $credentialId = 0
        if (-not $CredentialIdByScope.ContainsKey($scope) -or
            -not [int]::TryParse([string]$CredentialIdByScope[$scope], [ref]$credentialId) -or $credentialId -le 0) {
            throw "A valid WUG REST credential ID is required for '$scope'."
        }
        $scopeMarker = Get-LoadMasterHealthAssignmentMarker -UniqueKey "${scope}:active:vs:0"
        $scopeHash = $scopeMarker.Split('/')[2]
        if ($scopeHashes.ContainsKey($scopeHash)) { throw "Duplicate LoadMaster scope '$scope'." }
        $scopeHashes.Add($scopeHash, $scope)
        try { $serviceKeys = ConvertFrom-Json -InputObject $appliance.HealthInventoryServiceKeys -ErrorAction Stop }
        catch { throw "LoadMaster inventory for '$scope' has invalid service identities." }
        if ($serviceKeys -isnot [array]) { throw "LoadMaster inventory for '$scope' has invalid service identities." }
        $keys = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($key in $serviceKeys) {
            if ($key -isnot [string] -or $key -notmatch '^LM:.+:\d+:active:(vs:\d+|subvs:\d+|rs:\d+:\d+)$' -or
                $key.Substring(0, $key.LastIndexOf(':active:', [StringComparison]::OrdinalIgnoreCase)) -ine $scope -or
                -not $keys.Add($key)) {
                throw "LoadMaster inventory for '$scope' has invalid or duplicate service identities."
            }
        }
        $scopes[$scope] = @{ ObservedAt = $observed; CredentialId = $credentialId; RemainingKeys = $keys }
    }
    if (-not $scopes.Count) { throw 'A fresh LoadMaster appliance inventory is required.' }

    $expected = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    foreach ($item in @($Plan | Where-Object { $_.ProviderName -eq 'LoadMaster' -and
        ($_.UniqueKey -match ':active:(vs:\d+|subvs:\d+|rs:\d+:\d+)$' -or
            ($_.UniqueKey -match ':active:health$' -and $_.PSObject.Properties['AssignmentEnabled'])) })) {
        $scope = $item.UniqueKey.Substring(0, $item.UniqueKey.LastIndexOf(':active:', [StringComparison]::OrdinalIgnoreCase))
        $marker = Get-LoadMasterHealthAssignmentMarker -UniqueKey $item.UniqueKey
        $stem = $marker.Substring(0, $marker.LastIndexOf('/'))
        $isAppliance = $item.UniqueKey -match ':active:health$'
        if ($isAppliance) { $expectedUrl = "https://$($scope.Substring(3))/accessv2?cmd=stats" }
        else {
            $null = $item.UniqueKey -match ':active:(?:vs|subvs|rs):(\d+)'
            $expectedUrl = "https://$($scope.Substring(3))/accessv2?cmd=showvs&vs=$($Matches[1])"
        }
        if (-not $scopes.ContainsKey($scope) -or
            (-not $isAppliance -and -not $scopes[$scope].RemainingKeys.Remove($item.UniqueKey)) -or $expected.ContainsKey($stem) -or
            $item.ItemType -ne 'ActiveMonitor' -or $item.MonitorType -ne 'RestApi' -or
            $item.AssignmentComment -cne $marker -or $item.AssignmentEnabled -isnot [bool] -or
            $item.ObservedHealthStatus -notin @('Up', 'Down', 'Disabled', 'Unchecked') -or
            $item.AssignmentEnabled -ne ($item.ObservedHealthStatus -in @('Up', 'Down')) -or
            $item.MonitorParams -isnot [hashtable] -or $item.MonitorParams.RestApiUseAnonymous -ne '0' -or
            $item.MonitorParams.RestApiUrl -cne $expectedUrl) {
            throw "LoadMaster health plan '$($item.UniqueKey)' is invalid or ambiguous."
        }
        $expected.Add($stem, @{ Item = $item; Scope = $scope })
    }
    foreach ($scope in $scopes.Keys) {
        if ($scopes[$scope].RemainingKeys.Count) { throw "LoadMaster health plan for '$scope' is incomplete." }
    }

    $assignments = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::Ordinal)
    $pageId = $null
    $seenPages = @{}
    $page = 0
    do {
        $uri = "$($global:WhatsUpServerBaseURI)/api/v1/monitors/-/assignments/-?type=active&view=status&deviceView=id&limit=250"
        if ($pageId) { $uri += "&pageId=$([uri]::EscapeDataString([string]$pageId))" }
        $response = Get-WUGAPIResponse -Uri $uri -Method GET -MaxRetries 0 -ErrorAction Stop
        if (-not $response -or $response.success -eq $false -or
            @($response.errors | Where-Object { $_ }).Count -or
            -not $response.PSObject.Properties['data'] -or $response.data -isnot [array] -or
            -not $response.paging -or -not $response.paging.PSObject.Properties['size'] -or
            $response.paging.size -ne @($response.data).Count) {
            throw 'WUG returned an incomplete active assignment page.'
        }
        foreach ($assignment in $response.data) {
            $comment = [string]$assignment.active.comment
            if (-not $comment.StartsWith('WUGDiscovery.LM/v1/', [StringComparison]::Ordinal)) { continue }
            if ($comment -cnotmatch '^WUGDiscovery\.LM/v1/([A-Za-z0-9_-]{43})/([A-Za-z0-9_-]{43})/(managed|optout)$') {
                throw 'WUG contains a malformed LoadMaster assignment ownership marker.'
            }
            if (-not $scopeHashes.ContainsKey($Matches[1])) { continue }
            $stem = $comment.Substring(0, $comment.LastIndexOf('/'))
            if (-not $expected.ContainsKey($stem) -or $assignments.ContainsKey($stem)) {
                throw 'WUG contains a missing or duplicate managed LoadMaster health identity.'
            }
            $assignments.Add($stem, $assignment)
        }
        $pageId = $response.paging.nextPageId
        $page++
        if ($pageId -and ($seenPages.ContainsKey([string]$pageId) -or $page -ge 100)) {
            throw 'WUG active assignment pagination repeated or exceeded its limit.'
        }
        if ($pageId) { $seenPages[[string]$pageId] = $true }
    } while ($pageId)
    if ($assignments.Count -ne $expected.Count) {
        throw 'A planned LoadMaster health assignment is missing from WUG.'
    }

    $library = Get-WUGMonitorLibraryMap -Type active -AsObject -RejectDuplicateNames
    $work = [System.Collections.Generic.List[object]]::new()
    foreach ($stem in $expected.Keys) {
        $item = $expected[$stem].Item
        $scope = $expected[$stem].Scope
        $assignment = $assignments[$stem]
        $deviceId = 0; $assignmentId = 0; $monitorId = 0
        if (-not [int]::TryParse([string]$assignment.device.id, [ref]$deviceId) -or $deviceId -le 0 -or
            -not [int]::TryParse([string]$assignment.id, [ref]$assignmentId) -or $assignmentId -le 0 -or
            -not [int]::TryParse([string]$assignment.monitorTypeId, [ref]$monitorId) -or $monitorId -le 0 -or
            $assignment.type -ne 'active' -or $assignment.enabled -isnot [bool] -or
            $assignment.monitorTypeClassId -ne 'f0610672-d515-4268-bd21-ac5ebb1476ff' -or
            $assignment.monitorTypeName -cne $item.Name -or -not $library.ContainsKey($item.Name) -or
            [string]$library[$item.Name].id -ne [string]$monitorId) {
            throw "WUG assignment for '$($item.UniqueKey)' has an invalid identity."
        }
        Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $library[$item.Name]
        $credentialUri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/credentials/-?type=restapi&view=basic"
        $credentialResponse = Get-WUGAPIResponse -Uri $credentialUri -Method GET -MaxRetries 0 -ErrorAction Stop
        if (-not $credentialResponse -or $credentialResponse.success -eq $false -or
            @($credentialResponse.errors | Where-Object { $_ }).Count -or
            $credentialResponse.data -isnot [array] -or @($credentialResponse.data).Count -ne 1 -or
            [string]$credentialResponse.data[0].id -ne [string]$scopes[$scope].CredentialId) {
            throw "Device $deviceId does not have the expected WUG REST credential."
        }
        $assignmentUri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/monitors/$assignmentId"
        $read = Get-WUGAPIResponse -Uri "$assignmentUri`?view=status" -Method GET -MaxRetries 0 -ErrorAction Stop
        $current = $read.data
        if (-not $read -or $read.success -eq $false -or @($read.errors | Where-Object { $_ }).Count -or
            @($current.errors | Where-Object { $_ }).Count -or -not $current -or
            [string]$current.id -ne [string]$assignmentId -or [string]$current.monitorTypeId -ne [string]$monitorId -or
            $current.type -ne 'active' -or $current.monitorTypeClassId -ne 'f0610672-d515-4268-bd21-ac5ebb1476ff' -or
            $current.enabled -isnot [bool] -or $current.enabled -ne $assignment.enabled -or
            $current.active.comment -cne $assignment.active.comment) {
            throw "WUG assignment $assignmentId changed during preflight."
        }
        $work.Add([pscustomobject]@{
            Item = $item; Scope = $scope; DeviceId = $deviceId; AssignmentId = $assignmentId
            MonitorId = $monitorId; Uri = $assignmentUri; Enabled = $current.enabled
            Comment = $current.active.comment; OptedOut = $current.active.comment.EndsWith('/optout', [StringComparison]::Ordinal)
        })
    }

    $updated = 0; $unchanged = 0; $optedOut = 0; $planned = 0
    try {
        foreach ($entry in $work) {
            if ($entry.OptedOut) { $optedOut++; continue }
            if ($entry.Enabled -eq $entry.Item.AssignmentEnabled) { $unchanged++; continue }
            if (-not $PSCmdlet.ShouldProcess("Device $($entry.DeviceId) assignment $($entry.AssignmentId)", "Set LoadMaster health enabled to $($entry.Item.AssignmentEnabled)")) {
                $planned++; continue
            }
            $age = [DateTimeOffset]::UtcNow - $scopes[$entry.Scope].ObservedAt
            if ($age.TotalSeconds -lt 0 -or $age.TotalSeconds -gt 300) { throw 'LoadMaster inventory became stale before the assignment update.' }
            $read = Get-WUGAPIResponse -Uri "$($entry.Uri)`?view=status" -Method GET -MaxRetries 0 -ErrorAction Stop
            $current = $read.data
            if (-not $read -or $read.success -eq $false -or @($read.errors | Where-Object { $_ }).Count -or
                @($current.errors | Where-Object { $_ }).Count -or -not $current -or
                [string]$current.id -ne [string]$entry.AssignmentId -or [string]$current.monitorTypeId -ne [string]$entry.MonitorId -or
                $current.type -ne 'active' -or $current.monitorTypeClassId -ne 'f0610672-d515-4268-bd21-ac5ebb1476ff' -or
                $current.enabled -isnot [bool] -or $current.enabled -ne $entry.Enabled -or $current.active.comment -cne $entry.Comment) {
                throw "WUG assignment $($entry.AssignmentId) changed before update."
            }
            $body = @{ enabled = $entry.Item.AssignmentEnabled } | ConvertTo-Json -Compress
            $update = Get-WUGAPIResponse -Uri $entry.Uri -Method PUT -Body $body -MaxRetries 0 -ErrorAction Stop
            if (-not $update -or $update.success -eq $false -or $update.data.success -eq $false -or
                ($null -ne $update.data.successful -and $update.data.successful -ne 1) -or
                @($update.errors | Where-Object { $_ }).Count -or @($update.data.errors | Where-Object { $_ }).Count) {
                throw "WUG did not confirm assignment $($entry.AssignmentId)."
            }
            $readback = Get-WUGAPIResponse -Uri "$($entry.Uri)`?view=status" -Method GET -MaxRetries 0 -ErrorAction Stop
            $actual = $readback.data
            if (-not $readback -or $readback.success -eq $false -or @($readback.errors | Where-Object { $_ }).Count -or
                @($actual.errors | Where-Object { $_ }).Count -or -not $actual -or
                [string]$actual.id -ne [string]$entry.AssignmentId -or [string]$actual.monitorTypeId -ne [string]$entry.MonitorId -or
                $actual.type -ne 'active' -or $actual.monitorTypeClassId -ne 'f0610672-d515-4268-bd21-ac5ebb1476ff' -or
                $actual.enabled -isnot [bool] -or $actual.enabled -ne $entry.Item.AssignmentEnabled -or
                $actual.active.comment -cne $entry.Comment) {
                throw "WUG did not persist assignment $($entry.AssignmentId)."
            }
            $updated++
        }
    }
    catch {
        throw "LoadMaster reconciliation stopped after $updated confirmed updates; WUG may be partially changed. $($_.Exception.Message)"
    }
    return [pscustomobject]@{ Updated = $updated; Unchanged = $unchanged; OptedOut = $optedOut; Planned = $planned }
}

# ============================================================================
# LoadMaster API Helper
# ============================================================================

function Invoke-LoadMasterAPI {
    <#
    .SYNOPSIS
        Calls a LoadMaster APIv2 command via POST to /accessv2.
    .PARAMETER LMHost
        LoadMaster hostname or IP.
    .PARAMETER LMPort
        API port (default 443).
    .PARAMETER Command
        API command name (stats, listvs, showvs, etc.).
    .PARAMETER Params
        Additional parameters as a hashtable (e.g. @{ vs = '1' }).
    .PARAMETER ApiKey
        API key for authentication.
    .PARAMETER Credential
        PSCredential for Basic Auth (bal:password).
    .PARAMETER IgnoreCertErrors
        Skip SSL certificate validation.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$LMHost,
        [int]$LMPort = 443,
        [Parameter(Mandatory)][string]$Command,
        [hashtable]$Params,
        [string]$ApiKey,
        [PSCredential]$Credential,
        [bool]$IgnoreCertErrors = $true
    )

    # Enforce TLS 1.2
    if ([System.Net.ServicePointManager]::SecurityProtocol -notmatch 'Tls12') {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    }

    $uri = "https://${LMHost}:${LMPort}/accessv2"
    $body = @{ cmd = $Command }

    if ($ApiKey) {
        $body['apikey'] = $ApiKey
    }
    elseif ($Credential) {
        $body['apiuser'] = $Credential.UserName
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Credential.Password)
        try {
            $body['apipass'] = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        }
        finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }

    if ($Params) {
        foreach ($k in $Params.Keys) { $body[$k] = $Params[$k] }
    }

    $jsonBody = $body | ConvertTo-Json -Depth 10 -Compress

    $irmSplat = @{
        Uri         = $uri
        Method      = 'POST'
        Body        = $jsonBody
        ContentType = 'application/json'
        ErrorAction = 'Stop'
    }

    $oldCallback = [System.Net.ServicePointManager]::ServerCertificateValidationCallback
    try {
        if ($IgnoreCertErrors) {
            if ($PSVersionTable.PSEdition -eq 'Core') {
                $irmSplat['SkipCertificateCheck'] = $true
            }
            else {
                [System.Net.ServicePointManager]::ServerCertificateValidationCallback = { $true }
                if (-not $script:_LMCertBypassWarningShown) {
                    Write-Warning "SSL certificate validation is disabled during LoadMaster API calls. Use -IgnoreCertErrors `$false to enforce validation."
                    $script:_LMCertBypassWarningShown = $true
                }
            }
        }
        $resp = Invoke-RestMethod @irmSplat
    }
    finally {
        if ($IgnoreCertErrors -and $PSVersionTable.PSEdition -ne 'Core') {
            [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $oldCallback
        }
    }

    # LoadMaster can return keys differing only by case, which ConvertFrom-Json rejects.
    if ($resp -is [string]) {
        if ($resp.TrimStart().StartsWith('[')) {
            throw "LoadMaster API command '$Command' returned an empty or non-object response."
        }
        try {
            $resp = $resp | ConvertFrom-Json -ErrorAction Stop
        }
        catch {
            try {
                if ($PSVersionTable.PSEdition -eq 'Core') {
                    $resp = ConvertFrom-Json -InputObject $resp -AsHashtable -ErrorAction Stop
                }
                else {
                    Add-Type -AssemblyName System.Web.Extensions -ErrorAction Stop
                    $serializer = New-Object System.Web.Script.Serialization.JavaScriptSerializer
                    $serializer.MaxJsonLength = [int]::MaxValue
                    $resp = $serializer.DeserializeObject($resp)
                }
            }
            catch {
                throw "LoadMaster API command '$Command' returned invalid or unsupported JSON."
            }
        }
        if ($resp -is [string]) {
            throw "LoadMaster API command '$Command' returned a JSON string instead of an object."
        }
    }

    if ($null -eq $resp -or
        ($resp.GetType() -ne [System.Management.Automation.PSCustomObject] -and
         $resp -isnot [System.Collections.IDictionary])) {
        throw "LoadMaster API command '$Command' returned an empty or non-object response."
    }

    if ($resp.code -and [int]$resp.code -ne 200) {
        throw "LoadMaster API error ($Command): $($resp.message) (code $($resp.code))"
    }

    return $resp
}

# ============================================================================
# LoadMaster Discovery Provider
# ============================================================================

Register-DiscoveryProvider -Name 'LoadMaster' `
    -MatchAttribute 'DiscoveryHelper.LoadMaster' `
    -AuthType 'BasicAuth' `
    -DefaultPort 443 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $true `
    -DiscoverScript {
        param($ctx)

        $inventoryObservedAt = [DateTime]::UtcNow.ToString('o', [Globalization.CultureInfo]::InvariantCulture)
        $items = @()
        $healthIssues = [System.Collections.Generic.List[object]]::new()
        $reportHealthIssue = {
            param([string]$Kind, [string]$Identity, [string]$Message)
            $healthIssues.Add([pscustomobject]@{ Kind = $Kind; Identity = $Identity; Message = $Message })
            Write-Warning $Message
        }
        $lmHost = $ctx.DeviceIP
        $lmPort = if ($ctx.Port) { $ctx.Port } else { 443 }
        $nameScope = "${lmHost}:${lmPort}"
        $ignoreCert = if ($ctx.IgnoreCertErrors -eq $false) { $false } else { $true }
        $ignoreCertStr = if ($ignoreCert) { '1' } else { '0' }

        # --- Resolve credential ---
        $apiKey = $null
        $credential = $null
        $authMode = 'ApiKey'

        if ($ctx.Credential) {
            if ($ctx.Credential -is [string]) {
                $apiKey = $ctx.Credential
            }
            elseif ($ctx.Credential -is [PSCredential]) {
                $credential = $ctx.Credential
                $authMode = 'BasicAuth'
            }
            elseif ($ctx.Credential.ApiKey) {
                $apiKey = $ctx.Credential.ApiKey
            }
            elseif ($ctx.Credential.UserName -or $ctx.Credential.Username) {
                $uname = if ($ctx.Credential.UserName) { $ctx.Credential.UserName } else { $ctx.Credential.Username }
                $pw = $ctx.Credential.Password
                if ($pw -is [System.Security.SecureString]) {
                    $credential = New-Object System.Management.Automation.PSCredential($uname, $pw)
                }
                else {
                    $secPw = ConvertTo-SecureString -String "$pw" -AsPlainText -Force
                    $credential = New-Object System.Management.Automation.PSCredential($uname, $secPw)
                }
                $authMode = 'BasicAuth'
            }
        }

        $apiSplat = @{
            LMHost          = $lmHost
            LMPort          = $lmPort
            IgnoreCertErrors = $ignoreCert
        }
        if ($apiKey)     { $apiSplat['ApiKey'] = $apiKey }
        if ($credential) { $apiSplat['Credential'] = $credential }

        # Helper: build monitor URL for WUG polling (GET to /accessv2 with query params)
        $monBaseUrl = "https://${lmHost}:${lmPort}/accessv2"
        $authSuffix = ''
        $useAnonymous = '0'
        if ($apiKey) {
            $authSuffix = "&apikey=$([uri]::EscapeDataString($apiKey))"
            $useAnonymous = '1'
        }

        # ================================================================
        # Phase 1: System Discovery
        # ================================================================
        Write-Host "  Querying LoadMaster system stats..." -ForegroundColor DarkGray
        $sysStats = $null
        try {
            $sysStats = Invoke-LoadMasterAPI @apiSplat -Command 'stats'
        }
        catch {
            throw "Failed to query LoadMaster system stats: $($_.Exception.Message)"
        }

        # Get system info
        $hostname = ''
        $version = ''
        $hamode = 0
        $serialNumber = ''
        try {
            $infoResp = Invoke-LoadMasterAPI @apiSplat -Command 'getall'
            if ($infoResp.hostname)     { $hostname = "$($infoResp.hostname)" }
            if ($infoResp.version)      { $version = "$($infoResp.version)" }
            if ($null -ne $infoResp.hamode) { $hamode = [int]$infoResp.hamode }
            if ($infoResp.serialnumber) { $serialNumber = "$($infoResp.serialnumber)" }
        }
        catch {
            Write-Verbose "Could not fetch system info: $_"
            # Try individual gets as fallback
            try { $hostname = "$((Invoke-LoadMasterAPI @apiSplat -Command 'get' -Params @{param='hostname'}).hostname)" } catch { }
            try { $version = "$((Invoke-LoadMasterAPI @apiSplat -Command 'get' -Params @{param='version'}).version)" } catch { }
        }
        if (-not $hostname) { $hostname = $lmHost }

        Write-Host "    Hostname: $hostname" -ForegroundColor DarkGray
        Write-Host "    Version: $version" -ForegroundColor DarkGray
        Write-Host "    Serial: $serialNumber" -ForegroundColor DarkGray
        Write-Host "    HA Mode: $(switch ($hamode) { 0 {'None'} 1 {'Master'} 2 {'Standby'} default {"$hamode"} })" -ForegroundColor DarkGray

        # --- Helper: extract all numeric properties from a PSObject ---
        # Returns array of @{ Field; Label; JsonPath; Value }
        $extractNumericProps = {
            param([object]$Obj, [string]$JsonPrefix, [string]$LabelPrefix, [string[]]$Skip)
            $out = @()
            if ($null -eq $Obj) { return $out }
            $properties = if ($Obj -is [System.Collections.IDictionary]) {
                foreach ($key in $Obj.Keys) { [pscustomobject]@{ Name = $key; Value = $Obj[$key] } }
            }
            else { $Obj.PSObject.Properties }
            foreach ($p in $properties) {
                if ($Skip -contains $p.Name) { continue }
                $v = $p.Value
                if ($null -eq $v) { continue }
                $numVal = $null
                $isNum = ($v -is [int]) -or ($v -is [long]) -or ($v -is [double]) -or ($v -is [decimal])
                if (-not $isNum -and ($v -is [string])) { $isNum = [double]::TryParse($v, [ref]$numVal) }
                if ($isNum) {
                    if ($null -eq $numVal) { $numVal = [double]$v }
                    if ([double]::IsNaN($numVal) -or [double]::IsInfinity($numVal)) {
                        Write-Warning "Skipping non-finite LoadMaster metric '$($p.Name)'."
                        continue
                    }
                    $out += @{
                        Field    = $p.Name
                        Label    = if ($LabelPrefix) { "${LabelPrefix} $($p.Name)" } else { $p.Name }
                        JsonPath = "${JsonPrefix}.$($p.Name)"
                        Value    = $numVal
                    }
                }
            }
            return $out
        }

        $identitySelector = {
            param([object]$Obj, [string[]]$Fields)
            $conditions = @()
            foreach ($field in $Fields) {
                if ($Obj -is [System.Collections.IDictionary]) {
                    $names = @($Obj.Keys | Where-Object { $_ -ieq $field })
                    if ($names.Count -ne 1) { return $null }
                    $name = [string]$names[0]
                    $value = $Obj[$name]
                }
                else {
                    $properties = @($Obj.PSObject.Properties | Where-Object { $_.Name -ieq $field })
                    if ($properties.Count -ne 1) { return $null }
                    $name = $properties[0].Name
                    $value = $properties[0].Value
                }
                if ($null -eq $value -or $name -notmatch '^[A-Za-z_][A-Za-z0-9_]*$') { return $null }
                if ($field -in @('Index', 'VSIndex', 'RSIndex') -and "$value" -notmatch '^\d+$') { return $null }
                if ($value -is [string]) {
                    if ([string]::IsNullOrWhiteSpace($value) -or $value -match '[\x00-\x1f]') { return $null }
                    $literal = "'" + $value.Replace('\', '\\').Replace("'", "\'") + "'"
                }
                elseif ($value -is [int] -or $value -is [long]) {
                    $literal = [Convert]::ToString($value, [Globalization.CultureInfo]::InvariantCulture)
                }
                else { return $null }
                $conditions += '@.' + $name + ' == ' + $literal
            }
            return ($conditions -join ' && ')
        }
        $selectorCounts = {
            param([object[]]$Entries, [string[]]$Fields)
            $counts = [System.Collections.Generic.Dictionary[string, int]]::new([StringComparer]::Ordinal)
            foreach ($entry in $Entries) {
                $selector = & $identitySelector $entry $Fields
                if ($selector) {
                    if ($counts.ContainsKey($selector)) { $counts[$selector]++ }
                    else { $counts[$selector] = 1 }
                }
            }
            return ,$counts
        }
        $downComparison = {
            param([string]$Path)
            ConvertTo-Json -InputObject @(@{
                JsonPathQuery  = $Path
                AttributeType  = 1
                ComparisonType = 2
                CompareValue   = 'Down'
            }) -Compress
        }

        # ====================================================================
        # Discover ALL system metrics from nested stats response
        # ====================================================================
        $systemMetrics = [System.Collections.ArrayList]@()

        # CPU totals ($.CPU.total.*)
        if ($sysStats.CPU -and $sysStats.CPU.total) {
            foreach ($m in (& $extractNumericProps $sysStats.CPU.total '$.CPU.total' 'CPU' @())) {
                [void]$systemMetrics.Add($m)
            }
        }

        # Memory ($.Memory.*)
        if ($sysStats.Memory) {
            foreach ($m in (& $extractNumericProps $sysStats.Memory '$.Memory' 'Mem' @())) {
                [void]$systemMetrics.Add($m)
            }
        }

        # VS aggregate totals ($.VStotals.*)
        if ($sysStats.VStotals) {
            foreach ($m in (& $extractNumericProps $sysStats.VStotals '$.VStotals' 'VSTotals' @())) {
                [void]$systemMetrics.Add($m)
            }
        }

        # TPS ($.TPS.*)
        if ($sysStats.TPS) {
            foreach ($m in (& $extractNumericProps $sysStats.TPS '$.TPS' 'TPS' @())) {
                [void]$systemMetrics.Add($m)
            }
        }

        # Client limits ($.ClientLimits.Totals.*)
        if ($sysStats.ClientLimits -and $sysStats.ClientLimits.Totals) {
            foreach ($m in (& $extractNumericProps $sysStats.ClientLimits.Totals '$.ClientLimits.Totals' 'Clients' @())) {
                [void]$systemMetrics.Add($m)
            }
        }

        # Network interfaces
        if ($sysStats.Network -and $sysStats.Network.Interface) {
            $ifaces = @($sysStats.Network.Interface)
            $ifCounts = & $selectorCounts $ifaces @('Name')
            foreach ($iface in $ifaces) {
                $selector = & $identitySelector $iface @('Name')
                if (-not $selector -or $ifCounts[$selector] -ne 1) {
                    Write-Warning 'Skipping LoadMaster interface metrics with a missing or duplicate identity.'
                    continue
                }
                $ifName = "$($iface.Name)"
                $ifPrefix = '$.Network.Interface[?(' + $selector + ')]'
                foreach ($m in (& $extractNumericProps $iface $ifPrefix "Net ${ifName}" @('Name', 'ifaceID'))) {
                    [void]$systemMetrics.Add($m)
                }
            }
        }

        # Disk partitions
        if ($sysStats.DiskUsage -and $sysStats.DiskUsage.partition) {
            $parts = @($sysStats.DiskUsage.partition)
            $partCounts = & $selectorCounts $parts @('name')
            foreach ($part in $parts) {
                $selector = & $identitySelector $part @('name')
                if (-not $selector -or $partCounts[$selector] -ne 1) {
                    Write-Warning 'Skipping LoadMaster disk metrics with a missing or duplicate identity.'
                    continue
                }
                $partName = "$($part.name)"
                $diskPrefix = '$.DiskUsage.partition[?(' + $selector + ')]'
                foreach ($m in (& $extractNumericProps $part $diskPrefix "Disk ${partName}" @('name'))) {
                    [void]$systemMetrics.Add($m)
                }
            }
        }

        Write-Host "    System metrics: $($systemMetrics.Count) available" -ForegroundColor DarkGray

        # ---- Pre-build VS and RS stats maps from stats response ----
        $vsStatsMap = @{}
        $ambiguousVs = @{}
        if ($sysStats.Vs) {
            $vsArr = @($sysStats.Vs)
            $vsCounts = & $selectorCounts $vsArr @('Index')
            foreach ($vsE in $vsArr) {
                $vIdx = "$($vsE.Index)"
                $selector = & $identitySelector $vsE @('Index')
                if (-not $selector -or $vsCounts[$selector] -ne 1) {
                    Write-Warning 'Skipping LoadMaster virtual-service metrics with a missing or duplicate identity.'
                    continue
                }
                if ($vsStatsMap.ContainsKey($vIdx) -or $ambiguousVs.ContainsKey($vIdx)) {
                    $vsStatsMap.Remove($vIdx)
                    $ambiguousVs[$vIdx] = $true
                    Write-Warning "Skipping LoadMaster virtual-service metrics with ambiguous index $vIdx."
                    continue
                }
                $vsPrefix = '$.Vs[?(' + $selector + ')]'
                $vMetrics = & $extractNumericProps $vsE $vsPrefix '' @('Index', 'ErrorCode', 'Enable', 'WafEnable', 'InterceptMode')
                $vsStatsMap[$vIdx] = @{ Metrics = $vMetrics }
            }
        }

        $rsStatsMap = @{}
        $ambiguousRs = @{}
        if ($sysStats.Rs) {
            $rsArr = @($sysStats.Rs)
            $rsCounts = & $selectorCounts $rsArr @('VSIndex', 'RSIndex')
            foreach ($rsE in $rsArr) {
                $rsKey = "$($rsE.VSIndex):$($rsE.RSIndex)"
                $selector = & $identitySelector $rsE @('VSIndex', 'RSIndex')
                if (-not $selector -or $rsCounts[$selector] -ne 1) {
                    Write-Warning 'Skipping LoadMaster real-server metrics with a missing or duplicate identity.'
                    continue
                }
                if ($rsStatsMap.ContainsKey($rsKey) -or $ambiguousRs.ContainsKey($rsKey)) {
                    $rsStatsMap.Remove($rsKey)
                    $ambiguousRs[$rsKey] = $true
                    Write-Warning "Skipping LoadMaster real-server metrics with ambiguous index $rsKey."
                    continue
                }
                $rsPrefix = '$.Rs[?(' + $selector + ')]'
                $rMetrics = & $extractNumericProps $rsE $rsPrefix '' @('VSIndex', 'RSIndex', 'Enable', 'Persist', 'Port')
                $rsStatsMap[$rsKey] = @{ Metrics = $rMetrics; Address = [string]$rsE.Addr; Port = [string]$rsE.Port }
            }
        }

        Write-Host "    VS stats entries: $($vsStatsMap.Count) | RS stats entries: $($rsStatsMap.Count)" -ForegroundColor DarkGray

        # --- Appliance monitor URL ---
        $statsUrl = "${monBaseUrl}?cmd=stats${authSuffix}"

        $applianceAttrs = @{
            'LoadMaster.Hostname'     = $hostname
            'LoadMaster.Version'      = $version
            'LoadMaster.Serial'       = $serialNumber
            'LoadMaster.HAMode'       = "$hamode"
            'LoadMaster.ApiHost'      = $lmHost
            'LoadMaster.ApiPort'      = "$lmPort"
            'LoadMaster.AuthMode'     = $authMode
            'LoadMaster.DeviceType'   = 'Appliance'
            'LoadMaster.MetricCount'  = "$($systemMetrics.Count)"
        }

        # --- Appliance active monitor (health check) ---
        $applianceItem = New-DiscoveredItem `
            -Name "LM Health [$nameScope]" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                    = $statsUrl
                RestApiMethod                 = 'GET'
                RestApiTimeoutMs              = '10000'
                RestApiIgnoreCertErrors       = $ignoreCertStr
                RestApiUseAnonymous           = $useAnonymous
                RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'
                RestApiComparisonList         = '[]'
            } `
            -UniqueKey "LM:${lmHost}:${lmPort}:active:health" `
            -DeviceId 0 `
            -Attributes $applianceAttrs `
            -Tags @('loadmaster', 'appliance', 'active')
        $applianceItem | Add-Member -NotePropertyName AssignmentEnabled -NotePropertyValue $true
        $applianceItem | Add-Member -NotePropertyName ObservedHealthStatus -NotePropertyValue 'Up'
        $applianceItem | Add-Member -NotePropertyName AssignmentComment -NotePropertyValue (Get-LoadMasterHealthAssignmentMarker -UniqueKey $applianceItem.UniqueKey)
        $items += $applianceItem

        # --- Appliance perf monitors (ALL discovered system metrics) ---
        foreach ($m in $systemMetrics) {
            $items += New-DiscoveredItem `
                -Name "LM $($m.Label) [$nameScope]" `
                -ItemType 'PerformanceMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams @{
                    RestApiUrl                = $statsUrl
                    RestApiJsonPath           = $m.JsonPath
                    RestApiHttpMethod         = 'GET'
                    RestApiHttpTimeoutMs      = '10000'
                    RestApiIgnoreCertErrors   = $ignoreCertStr
                    RestApiUseAnonymousAccess = $useAnonymous
                } `
                -UniqueKey "LM:${lmHost}:${lmPort}:perf:sys:$($m.JsonPath)" `
                -DeviceId 0 `
                -Attributes $applianceAttrs `
                -Tags @('loadmaster', 'appliance', 'performance', $m.Field.ToLower())
        }

        # ================================================================
        # Phase 2: Virtual Service Discovery
        # ================================================================
        Write-Host "  Listing virtual services..." -ForegroundColor DarkGray
        $vsList = @()
        try {
            $vsResp = Invoke-LoadMasterAPI @apiSplat -Command 'listvs'
            $hasVSList = if ($vsResp -is [System.Collections.IDictionary]) {
                $vsResp.Contains('VS')
            } else { $null -ne $vsResp.PSObject.Properties['VS'] }
            if (-not $hasVSList -or $null -eq $vsResp.VS) {
                & $reportHealthIssue 'VirtualServiceList' '' 'LoadMaster did not return a virtual service list; inventory may be incomplete.'
            }
            elseif ($vsResp.VS) {
                $vsList = @($vsResp.VS)
            }
        }
        catch {
            throw "Failed to list LoadMaster virtual services: $($_.Exception.Message)"
        }
        Write-Host "    Virtual services: $($vsList.Count)" -ForegroundColor DarkGray

        # ================================================================
        # Phase 3: VS + RS Drill-Down
        # ================================================================
        $vsDeviceIdx = 1
        $rsDeviceIdx = 1000
        $vsIdentityCounts = @{}
        foreach ($candidate in $vsList) {
            $candidateIndex = "$($candidate.Index)"
            if ($candidateIndex -notmatch '^\d+$') { continue }
            if (-not $vsIdentityCounts.ContainsKey($candidateIndex)) { $vsIdentityCounts[$candidateIndex] = 0 }
            $vsIdentityCounts[$candidateIndex]++
        }
        $vsDetails = @{}
        $subVSIdentityCounts = @{}
        foreach ($candidate in $vsList) {
            $candidateIndex = "$($candidate.Index)"
            if ($candidateIndex -notmatch '^\d+$' -or $vsIdentityCounts[$candidateIndex] -ne 1) { continue }
            try {
                $detail = Invoke-LoadMasterAPI @apiSplat -Command 'showvs' -Params @{ vs = $candidateIndex }
            }
            catch {
                throw "Could not get details for LoadMaster VS ${candidateIndex}: $($_.Exception.Message)"
            }
            if ($null -ne $detail.Index -and "$($detail.Index)" -ne $candidateIndex) {
                throw "LoadMaster returned the wrong details for VS ${candidateIndex}."
            }
            if ($null -eq $detail.Index) {
                & $reportHealthIssue 'VirtualServiceIdentity' $candidateIndex "LoadMaster VS ${candidateIndex} details have no index to verify."
            }
            $vsDetails[$candidateIndex] = $detail
            foreach ($subCandidate in @($detail.SubVS)) {
                $subIndex = "$($subCandidate.VSIndex)"
                if (-not $subIndex) { $subIndex = "$($subCandidate.Index)" }
                if ($subIndex -notmatch '^\d+$') { continue }
                if (-not $subVSIdentityCounts.ContainsKey($subIndex)) { $subVSIdentityCounts[$subIndex] = 0 }
                $subVSIdentityCounts[$subIndex]++
            }
        }
        $topLevelVS = @()
        foreach ($candidate in $vsList) {
            $candidateIndex = "$($candidate.Index)"
            if ($subVSIdentityCounts.ContainsKey($candidateIndex)) { continue }
            if ($vsDetails.ContainsKey($candidateIndex)) {
                $masterId = $vsDetails[$candidateIndex].MasterVSID
                $parsedMasterId = 0
                if ($null -ne $masterId -and
                    (-not [int]::TryParse("$masterId", [ref]$parsedMasterId) -or $parsedMasterId -ne 0)) {
                    & $reportHealthIssue 'SubVirtualServiceHierarchy' $candidateIndex "LoadMaster VS ${candidateIndex} references an absent or invalid parent."
                    continue
                }
            }
            $topLevelVS += $candidate
        }
        if ($vsList.Count -gt 0 -and $topLevelVS.Count -eq 0) {
            & $reportHealthIssue 'SubVirtualServiceHierarchy' '' 'LoadMaster returned virtual services without a verifiable top-level service.'
        }
        $vsList = $topLevelVS
        foreach ($vs in $vsList) {
            $vsIndex = "$($vs.Index)"
            if ($vsIndex -notmatch '^\d+$' -or $vsIdentityCounts[$vsIndex] -ne 1) {
                & $reportHealthIssue 'VirtualServiceIdentity' $vsIndex 'Skipping LoadMaster virtual service with a missing, invalid, or duplicate index.'
                continue
            }
            $vsNick = if ($vs.NickName) { "$($vs.NickName)" } else { '' }
            $vsAddr = if ($vs.VSAddress) { "$($vs.VSAddress)" } else { '' }
            $vsPort = if ($vs.VSPort) { "$($vs.VSPort)" } else { '' }
            $vsProto = if ($vs.VSProtocol) { "$($vs.VSProtocol)" } else { '' }
            $vsStatus = if ($vs.Status) { "$($vs.Status)" } else { 'Unknown' }
            $vsEnable = if ($vs.Enable) { "$($vs.Enable)" } else { '' }

            $vsLabel = if ($vsNick) { $vsNick } else { "${vsAddr}:${vsPort}" }
            Write-Host "    VS ${vsIndex}: $vsLabel (${vsAddr}:${vsPort} $vsProto) - $vsStatus" -ForegroundColor DarkGray

            # --- Get VS stats from the pre-built stats map ---
            $vsStatsEntry = $vsStatsMap[$vsIndex]
            $vsMetrics = if ($vsStatsEntry) { @($vsStatsEntry.Metrics) } else { @() }
            Write-Host "      Stats metrics: $($vsMetrics.Count)" -ForegroundColor DarkGray

            # --- Get RS list from showvs (now properly parsed) ---
            $rsArray = @()
            $subVSArray = @()
            $vsDetail = $vsDetails[$vsIndex]
            # showvs response has Rs at root level (no .VS wrapper)
            if ($vsDetail.Rs) { $rsArray = @($vsDetail.Rs) }
            if ($vsDetail.SubVS) { $subVSArray = @($vsDetail.SubVS) }
            $vsStatus = if ($vsDetail.Status) { "$($vsDetail.Status)" } else { 'Unknown' }
            $expectedRSCount = 0
            if ($null -eq $vsDetail.NumberOfRSs -or
                -not [int]::TryParse("$($vsDetail.NumberOfRSs)", [ref]$expectedRSCount) -or
                $expectedRSCount -lt 0 -or $expectedRSCount -ne ($rsArray.Count + $subVSArray.Count)) {
                & $reportHealthIssue 'RealServerCount' $vsIndex "LoadMaster VS ${vsIndex} real-server count is missing, invalid, or inconsistent."
            }

            # --- VS monitor URL (showvs for health check) ---
            $vsShowUrl = "${monBaseUrl}?cmd=showvs&vs=${vsIndex}${authSuffix}"
            $rsSources = [System.Collections.Generic.List[object]]::new()
            $rsSources.Add(@{ Index = $vsIndex; Label = $vsLabel; Url = $vsShowUrl; Entries = $rsArray })

            # --- VS device attributes ---
            $vsAttrs = @{
                'LoadMaster.DeviceType'      = 'VirtualService'
                'LoadMaster.VSIndex'         = $vsIndex
                'LoadMaster.VSAddress'       = $vsAddr
                'LoadMaster.VSPort'          = $vsPort
                'LoadMaster.VSProtocol'      = $vsProto
                'LoadMaster.VSNickName'      = $vsNick
                'LoadMaster.VSStatus'        = $vsStatus
                'LoadMaster.VSEnable'        = $vsEnable
                'LoadMaster.ApiHost'         = $lmHost
                'LoadMaster.ApiPort'         = "$lmPort"
                'LoadMaster.ParentAppliance' = $hostname
                'LoadMaster.RSCount'         = "$($rsArray.Count)"
                'LoadMaster.SubVSCount'      = "$($subVSArray.Count)"
                'LoadMaster.MetricCount'     = "$($vsMetrics.Count)"
            }

            if ($vsStatus -in @('Up', 'Down', 'Disabled', 'Unchecked')) {
                $healthItem = New-DiscoveredItem `
                    -Name "LM VS Down Condition [$nameScope VS $vsIndex]" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams @{
                        RestApiUrl                    = $vsShowUrl
                        RestApiMethod                 = 'GET'
                        RestApiTimeoutMs              = '10000'
                        RestApiIgnoreCertErrors       = $ignoreCertStr
                        RestApiUseAnonymous           = $useAnonymous
                        RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'
                        RestApiComparisonList         = (& $downComparison "['Status']")
                    } `
                    -UniqueKey "LM:${lmHost}:${lmPort}:active:vs:${vsIndex}" `
                    -DeviceId $vsDeviceIdx `
                    -Attributes $vsAttrs `
                    -Tags @('loadmaster', 'vs', 'active')
                $healthItem | Add-Member -NotePropertyName AssignmentEnabled -NotePropertyValue ($vsStatus -in @('Up', 'Down'))
                $healthItem | Add-Member -NotePropertyName ObservedHealthStatus -NotePropertyValue $vsStatus
                $healthItem | Add-Member -NotePropertyName AssignmentComment -NotePropertyValue (Get-LoadMasterHealthAssignmentMarker -UniqueKey $healthItem.UniqueKey)
                $items += $healthItem
            }
            else {
                & $reportHealthIssue 'VirtualServiceStatus' $vsIndex "Skipping LoadMaster VS ${vsIndex} health monitor because its status is '$vsStatus'."
            }

            # --- VS perf monitors (from stats.Vs[] via stats endpoint) ---
            foreach ($m in $vsMetrics) {
                $items += New-DiscoveredItem `
                    -Name "LM VS $($m.Label) [$nameScope VS $vsIndex]" `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams @{
                        RestApiUrl                = $statsUrl
                        RestApiJsonPath           = $m.JsonPath
                        RestApiHttpMethod         = 'GET'
                        RestApiHttpTimeoutMs      = '10000'
                        RestApiIgnoreCertErrors   = $ignoreCertStr
                        RestApiUseAnonymousAccess = $useAnonymous
                    } `
                    -UniqueKey "LM:${lmHost}:${lmPort}:perf:vs:${vsIndex}:$($m.Field)" `
                    -DeviceId $vsDeviceIdx `
                    -Attributes $vsAttrs `
                    -Tags @('loadmaster', 'vs', 'performance', $m.Field.ToLower())
            }

            $vsDeviceIdx++

            # ============================================================
            # Phase 3a: SubVS Drill-Down (if present)
            # ============================================================
            if ($subVSArray.Count -gt 0) {
                Write-Host "      SubVS: $($subVSArray.Count)" -ForegroundColor DarkGray
                foreach ($subVS in $subVSArray) {
                    $subVSIndex = "$($subVS.VSIndex)"
                    if (-not $subVSIndex) { $subVSIndex = "$($subVS.Index)" }
                    if ($subVSIndex -notmatch '^\d+$' -or $subVSIndex -eq $vsIndex -or
                        $subVSIdentityCounts[$subVSIndex] -ne 1 -or
                        ($vsIdentityCounts.ContainsKey($subVSIndex) -and $vsIdentityCounts[$subVSIndex] -ne 1)) {
                        & $reportHealthIssue 'SubVirtualServiceIdentity' $vsIndex "Skipping LoadMaster SubVS under VS ${vsIndex} with a missing, invalid, or ambiguous index."
                        continue
                    }

                    $subVSLabel = if ($subVS.NickName) { "$($subVS.NickName)" } else { "SubVS-$subVSIndex" }
                    try {
                        $subVSDetail = Invoke-LoadMasterAPI @apiSplat -Command 'showvs' -Params @{ vs = $subVSIndex }
                    }
                    catch {
                        throw "Could not get details for LoadMaster SubVS ${subVSIndex}: $($_.Exception.Message)"
                    }
                    if ($null -ne $subVSDetail.Index -and "$($subVSDetail.Index)" -ne $subVSIndex) {
                        throw "LoadMaster returned the wrong details for SubVS ${subVSIndex}."
                    }
                    if ($null -eq $subVSDetail.Index) {
                        & $reportHealthIssue 'SubVirtualServiceIdentity' $subVSIndex "LoadMaster SubVS ${subVSIndex} details have no index to verify."
                    }
                    $subMasterId = $subVSDetail.MasterVSID
                    $parsedSubMasterId = 0
                    if ($null -ne $subMasterId -and
                        (-not [int]::TryParse("$subMasterId", [ref]$parsedSubMasterId) -or "$parsedSubMasterId" -ne $vsIndex)) {
                        & $reportHealthIssue 'SubVirtualServiceHierarchy' $subVSIndex "LoadMaster SubVS ${subVSIndex} does not identify VS ${vsIndex} as its parent."
                        continue
                    }
                    $subVSStatus = if ($subVSDetail.Status) { "$($subVSDetail.Status)" } else { 'Unknown' }
                    $subRSArray = @()
                    if ($subVSDetail.Rs) { $subRSArray = @($subVSDetail.Rs) }
                    $expectedSubRSCount = 0
                    if ($null -eq $subVSDetail.NumberOfRSs -or
                        -not [int]::TryParse("$($subVSDetail.NumberOfRSs)", [ref]$expectedSubRSCount) -or
                        $expectedSubRSCount -lt 0 -or $expectedSubRSCount -ne $subRSArray.Count) {
                        & $reportHealthIssue 'RealServerCount' $subVSIndex "LoadMaster SubVS ${subVSIndex} real-server count is missing, invalid, or inconsistent."
                    }
                    if (@($subVSDetail.SubVS | Where-Object { $null -ne $_ }).Count) {
                        & $reportHealthIssue 'SubVirtualServiceHierarchy' $subVSIndex "LoadMaster SubVS ${subVSIndex} contains nested subservices that cannot be verified."
                    }

                    # Get SubVS stats from stats map (SubVS have their own Index)
                    $subVSStats = $vsStatsMap[$subVSIndex]
                    $subVSMetrics = if ($subVSStats) { @($subVSStats.Metrics) } else { @() }
                    if (-not $subVSMetrics.Count) {
                        Write-Warning "LoadMaster SubVS ${subVSIndex} has no unambiguous numeric entry in REST stats.Vs; no SubVS aggregate performance monitors will be created. Parent VS and real-server counters are not SubVS aggregates."
                    }

                    $subVSShowUrl = "${monBaseUrl}?cmd=showvs&vs=${subVSIndex}${authSuffix}"
                    $rsSources.Add(@{ Index = $subVSIndex; Label = $subVSLabel; Url = $subVSShowUrl; Entries = $subRSArray
                        StatsParentVerified = ($null -ne $subMasterId) })

                    $subVSAttrs = @{
                        'LoadMaster.DeviceType'      = 'SubVirtualService'
                        'LoadMaster.VSIndex'         = $subVSIndex
                        'LoadMaster.VSStatus'        = $subVSStatus
                        'LoadMaster.ParentVSIndex'   = $vsIndex
                        'LoadMaster.ParentVSName'    = $vsLabel
                        'LoadMaster.ApiHost'         = $lmHost
                        'LoadMaster.ApiPort'         = "$lmPort"
                        'LoadMaster.ParentAppliance' = $hostname
                        'LoadMaster.MetricCount'     = "$($subVSMetrics.Count)"
                        'LoadMaster.PerformanceSource' = $(if ($subVSMetrics.Count) { 'REST stats.Vs' } else { 'Unavailable' })
                    }

                    if ($subVSStatus -in @('Up', 'Down', 'Disabled', 'Unchecked')) {
                        $healthItem = New-DiscoveredItem `
                            -Name "LM SubVS Down Condition [$nameScope VS $subVSIndex]" `
                            -ItemType 'ActiveMonitor' `
                            -MonitorType 'RestApi' `
                            -MonitorParams @{
                                RestApiUrl                    = $subVSShowUrl
                                RestApiMethod                 = 'GET'
                                RestApiTimeoutMs              = '10000'
                                RestApiIgnoreCertErrors       = $ignoreCertStr
                                RestApiUseAnonymous           = $useAnonymous
                                RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'
                                RestApiComparisonList         = (& $downComparison "['Status']")
                            } `
                            -UniqueKey "LM:${lmHost}:${lmPort}:active:subvs:${subVSIndex}" `
                            -DeviceId $vsDeviceIdx `
                            -Attributes $subVSAttrs `
                            -Tags @('loadmaster', 'subvs', 'active')
                        $healthItem | Add-Member -NotePropertyName AssignmentEnabled -NotePropertyValue ($subVSStatus -in @('Up', 'Down'))
                        $healthItem | Add-Member -NotePropertyName ObservedHealthStatus -NotePropertyValue $subVSStatus
                        $healthItem | Add-Member -NotePropertyName AssignmentComment -NotePropertyValue (Get-LoadMasterHealthAssignmentMarker -UniqueKey $healthItem.UniqueKey)
                        $items += $healthItem
                    }
                    else {
                        & $reportHealthIssue 'SubVirtualServiceStatus' $subVSIndex "Skipping LoadMaster SubVS ${subVSIndex} health monitor because its status is '$subVSStatus'."
                    }

                    # SubVS perf monitors (from stats.Vs[] via stats endpoint)
                    foreach ($m in $subVSMetrics) {
                        $items += New-DiscoveredItem `
                            -Name "LM SubVS $($m.Label) [$nameScope VS $subVSIndex]" `
                            -ItemType 'PerformanceMonitor' `
                            -MonitorType 'RestApi' `
                            -MonitorParams @{
                                RestApiUrl                = $statsUrl
                                RestApiJsonPath           = $m.JsonPath
                                RestApiHttpMethod         = 'GET'
                                RestApiHttpTimeoutMs      = '10000'
                                RestApiIgnoreCertErrors   = $ignoreCertStr
                                RestApiUseAnonymousAccess = $useAnonymous
                            } `
                            -UniqueKey "LM:${lmHost}:${lmPort}:perf:subvs:${subVSIndex}:$($m.Field)" `
                            -DeviceId $vsDeviceIdx `
                            -Attributes $subVSAttrs `
                            -Tags @('loadmaster', 'subvs', 'performance', $m.Field.ToLower())
                    }

                    $vsDeviceIdx++
                }
            }

            # ============================================================
            # Phase 3b: Real Server Drill-Down
            # ============================================================
            $rsIndexCounts = @{}
            foreach ($source in $rsSources) {
                foreach ($candidate in @($source.Entries)) {
                    $candidateIndex = [string]$candidate.RsIndex
                    if ($candidateIndex -notmatch '^\d+$') { continue }
                    if (-not $rsIndexCounts.ContainsKey($candidateIndex)) { $rsIndexCounts[$candidateIndex] = 0 }
                    $rsIndexCounts[$candidateIndex]++
                }
            }
            foreach ($rsSource in $rsSources) {
                $rsParentIndex = $rsSource.Index
                $rsParentLabel = $rsSource.Label
                $rsShowUrl = $rsSource.Url
                $rsArray = @($rsSource.Entries)
                if ($rsArray.Count -gt 0) {
                    Write-Host "      RS: $($rsArray.Count)" -ForegroundColor DarkGray
                }
                $rsHealthCounts = & $selectorCounts $rsArray @('VSIndex', 'RsIndex')
                $rsIdentityCounts = @{}
                foreach ($candidate in $rsArray) {
                    $candidateVSIndex = "$($candidate.VSIndex)"
                    $candidateRSIndex = if ($null -ne $candidate.RsIndex) { "$($candidate.RsIndex)" } else { "$($candidate.RSIndex)" }
                    if ($candidateVSIndex -notmatch '^\d+$' -or $candidateRSIndex -notmatch '^\d+$') { continue }
                    $candidateKey = "${candidateVSIndex}:${candidateRSIndex}"
                    if (-not $rsIdentityCounts.ContainsKey($candidateKey)) { $rsIdentityCounts[$candidateKey] = 0 }
                    $rsIdentityCounts[$candidateKey]++
                }
                foreach ($rs in $rsArray) {
                    $rsAddr = if ($rs.Addr) { "$($rs.Addr)" } else { '' }
                    $rsPort = if ($rs.Port) { "$($rs.Port)" } else { '' }
                    $rsStatus = if ($rs.Status) { "$($rs.Status)" } else { 'Unknown' }
                    $rsWeight = if ($null -ne $rs.Weight) { "$($rs.Weight)" } else { '' }
                    $rsLabel = "${rsAddr}:${rsPort}"

                    # Match RS to stats.Rs[] using VSIndex:RSIndex
                    $rsVSIdx = "$($rs.VSIndex)"
                    $rsRSIdx = if ($null -ne $rs.RsIndex) { "$($rs.RsIndex)" } elseif ($null -ne $rs.RSIndex) { "$($rs.RSIndex)" } else { '' }
                    $rsKey = "${rsVSIdx}:${rsRSIdx}"
                    $rsHealthSelector = & $identitySelector $rs @('VSIndex', 'RsIndex')
                    if ($rsVSIdx -ne $rsParentIndex -or -not $rsHealthSelector -or $rsIdentityCounts[$rsKey] -ne 1) {
                        & $reportHealthIssue 'RealServerIdentity' $rsKey "Skipping LoadMaster real server ${rsLabel}: identity is missing, ambiguous, or belongs to another virtual service."
                        continue
                    }
                    $rsStatsEntry = $rsStatsMap[$rsKey]
                    if (-not $rsStatsEntry -and $rsParentIndex -ne $vsIndex -and $rsSource.StatsParentVerified -and
                        $healthIssues.Count -eq 0 -and $rsIndexCounts[$rsRSIdx] -eq 1) {
                        $parentStatsKey = "${vsIndex}:${rsRSIdx}"
                        $parentStats = $rsStatsMap[$parentStatsKey]
                        if ($parentStats -and $rsAddr -and $rsPort -and
                            $parentStats.Address -ceq $rsAddr -and $parentStats.Port -ceq $rsPort) {
                            $rsStatsEntry = $parentStats
                        }
                    }
                    $rsMetrics = if ($rsStatsEntry) { @($rsStatsEntry.Metrics) } else { @() }

                    Write-Host "        RS: $rsLabel ($rsStatus) Weight=$rsWeight Metrics=$($rsMetrics.Count)" -ForegroundColor DarkGray

                    $rsAttrs = @{
                        'LoadMaster.DeviceType'      = 'RealServer'
                        'LoadMaster.RSAddress'       = $rsAddr
                        'LoadMaster.RSPort'          = $rsPort
                        'LoadMaster.RSStatus'        = $rsStatus
                        'LoadMaster.RSWeight'        = $rsWeight
                        'LoadMaster.RSIndex'         = $rsRSIdx
                        'LoadMaster.ParentVSIndex'   = $rsParentIndex
                        'LoadMaster.ParentVSName'    = $rsParentLabel
                        'LoadMaster.ApiHost'         = $lmHost
                        'LoadMaster.ApiPort'         = "$lmPort"
                        'LoadMaster.ParentAppliance' = $hostname
                        'LoadMaster.MetricCount'     = "$($rsMetrics.Count)"
                    }

                    if ($rsStatus -in @('Up', 'Down', 'Disabled', 'Unchecked') -and $rsHealthSelector -and
                        $rsVSIdx -eq $rsParentIndex -and $rsHealthCounts[$rsHealthSelector] -eq 1 -and
                        $rsIdentityCounts[$rsKey] -eq 1) {
                        $rsStatusPath = '$.Rs[?(' + $rsHealthSelector + ')].Status'
                        $healthItem = New-DiscoveredItem `
                            -Name "LM RS Down Condition [$nameScope VS $rsVSIdx RS $rsRSIdx]" `
                            -ItemType 'ActiveMonitor' `
                            -MonitorType 'RestApi' `
                            -MonitorParams @{
                                RestApiUrl                    = $rsShowUrl
                                RestApiMethod                 = 'GET'
                                RestApiTimeoutMs              = '10000'
                                RestApiIgnoreCertErrors       = $ignoreCertStr
                                RestApiUseAnonymous           = $useAnonymous
                                RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'
                                RestApiComparisonList         = (& $downComparison $rsStatusPath)
                            } `
                            -UniqueKey "LM:${lmHost}:${lmPort}:active:rs:${rsVSIdx}:${rsRSIdx}" `
                            -DeviceId $rsDeviceIdx `
                            -Attributes $rsAttrs `
                            -Tags @('loadmaster', 'rs', 'active')
                        $healthItem | Add-Member -NotePropertyName AssignmentEnabled -NotePropertyValue ($rsStatus -in @('Up', 'Down'))
                        $healthItem | Add-Member -NotePropertyName ObservedHealthStatus -NotePropertyValue $rsStatus
                        $healthItem | Add-Member -NotePropertyName AssignmentComment -NotePropertyValue (Get-LoadMasterHealthAssignmentMarker -UniqueKey $healthItem.UniqueKey)
                        $items += $healthItem
                    }
                    else {
                        & $reportHealthIssue 'RealServerStatus' $rsKey "Skipping LoadMaster real-server health monitor for ${rsLabel}: status is '$rsStatus' or identity is missing or ambiguous."
                    }

                    # RS perf monitors (from stats.Rs[] via stats endpoint)
                    foreach ($m in $rsMetrics) {
                        $items += New-DiscoveredItem `
                            -Name "LM RS $($m.Label) [$nameScope VS $rsVSIdx RS $rsRSIdx]" `
                            -ItemType 'PerformanceMonitor' `
                            -MonitorType 'RestApi' `
                            -MonitorParams @{
                                RestApiUrl                = $statsUrl
                                RestApiJsonPath           = $m.JsonPath
                                RestApiHttpMethod         = 'GET'
                                RestApiHttpTimeoutMs      = '10000'
                                RestApiIgnoreCertErrors   = $ignoreCertStr
                                RestApiUseAnonymousAccess = $useAnonymous
                            } `
                            -UniqueKey "LM:${lmHost}:${lmPort}:perf:rs:${rsVSIdx}:${rsRSIdx}:$($m.Field)" `
                            -DeviceId $rsDeviceIdx `
                            -Attributes $rsAttrs `
                            -Tags @('loadmaster', 'rs', 'performance', $m.Field.ToLower())
                    }

                    $rsDeviceIdx++
                }
            }
        }

        # ================================================================
        # Summary
        # ================================================================
        $duplicateNames = @($items | Group-Object -Property ItemType, Name | Where-Object { $_.Count -gt 1 })
        if ($duplicateNames.Count) {
            throw "LoadMaster discovery produced duplicate monitor names for ${nameScope}: $($duplicateNames.Name -join ', ')."
        }
        $applianceItem | Add-Member -NotePropertyName HealthInventoryIssueCount -NotePropertyValue $healthIssues.Count
        $applianceItem | Add-Member -NotePropertyName HealthInventoryIssues -NotePropertyValue (ConvertTo-Json -InputObject @($healthIssues.ToArray()) -Compress -Depth 3)
        $applianceItem | Add-Member -NotePropertyName HealthInventoryObservedAtUtc -NotePropertyValue $inventoryObservedAt
        $serviceKeys = @($items | Where-Object { $_.PSObject.Properties['AssignmentEnabled'] -and $_.UniqueKey -notmatch ':active:health$' } | ForEach-Object { $_.UniqueKey } | Sort-Object)
        $applianceItem | Add-Member -NotePropertyName HealthInventoryServiceKeys -NotePropertyValue (ConvertTo-Json -InputObject $serviceKeys -Compress -Depth 3)
        $activeCount = @($items | Where-Object { $_.ItemType -eq 'ActiveMonitor' }).Count
        $perfCount = @($items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' }).Count
        $rsTotal = @($rsStatsMap.Keys).Count
        Write-Host "  Discovery complete: $activeCount active monitors, $perfCount perf monitors" -ForegroundColor Green
        Write-Host "  Hierarchy: 1 appliance, $($vsList.Count) VS, $rsTotal RS" -ForegroundColor DarkGray

        return $items
    }

# ============================================================================
# LoadMaster Discovery Dashboard Export
# ============================================================================
function Export-LoadMasterDashboardHtml {
    <#
    .SYNOPSIS
        Generates a LoadMaster discovery dashboard from live API data.
    .PARAMETER LMHost
        LoadMaster hostname or IP.
    .PARAMETER LMPort
        API port (default 443).
    .PARAMETER ApiKey
        API key for authentication.
    .PARAMETER Credential
        PSCredential for Basic Auth.
    .PARAMETER OutputPath
        Path for the generated HTML file.
    .PARAMETER Title
        Dashboard title.
    .PARAMETER IgnoreCertErrors
        Skip SSL validation (default $true).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$LMHost,
        [int]$LMPort = 443,
        [string]$ApiKey,
        [PSCredential]$Credential,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$Title = 'LoadMaster Discovery Dashboard',
        [bool]$IgnoreCertErrors = $true
    )

    $apiSplat = @{
        LMHost           = $LMHost
        LMPort           = $LMPort
        IgnoreCertErrors = $IgnoreCertErrors
    }
    if ($ApiKey)     { $apiSplat['ApiKey'] = $ApiKey }
    if ($Credential) { $apiSplat['Credential'] = $Credential }

    # Gather live data
    $rows = @()

    # System stats
    try {
        $stats = Invoke-LoadMasterAPI @apiSplat -Command 'stats'
        $hostname = ''
        try { $hostname = "$((Invoke-LoadMasterAPI @apiSplat -Command 'get' -Params @{param='hostname'}).hostname)" } catch { Write-Warning "Could not get LoadMaster hostname: $($_.Exception.Message)"; $hostname = $LMHost }
        $version = ''
        try { $version = "$((Invoke-LoadMasterAPI @apiSplat -Command 'get' -Params @{param='version'}).version)" } catch { Write-Warning "Could not get LoadMaster version: $($_.Exception.Message)" }

        # Extract nested stats values
        $cpuUser = if ($stats.CPU -and $stats.CPU.total) { "$($stats.CPU.total.User)%" } else { 'N/A' }
        $memInfo = if ($stats.Memory) { "$($stats.Memory.MBused)/$($stats.Memory.MBtotal) MB ($($stats.Memory.percentmemused)%)" } else { 'N/A' }
        $vsActiveConns = if ($stats.VStotals -and $null -ne $stats.VStotals.TotalConns) { "$($stats.VStotals.TotalConns)" } else { 'N/A' }
        $tpsTotal = if ($stats.TPS) { "$($stats.TPS.Total)" } else { 'N/A' }
        $tpsSSL = if ($stats.TPS) { "$($stats.TPS.SSL)" } else { 'N/A' }
        $bytesPerSec = if ($stats.VStotals -and $null -ne $stats.VStotals.BytesPerSec) { "$($stats.VStotals.BytesPerSec)" } else { 'N/A' }

        $rows += [PSCustomObject]@{
            Type         = 'Appliance'
            Name         = $hostname
            Address      = $LMHost
            Port         = "$LMPort"
            Status       = 'Up'
            Version      = $version
            CPU          = $cpuUser
            Memory       = $memInfo
            ActiveConns  = $vsActiveConns
            TotalConns   = if ($stats.VStotals) { "$($stats.VStotals.TotalConns)" } else { 'N/A' }
            TPS          = $tpsTotal
            SSL_TPS      = $tpsSSL
            BytesPerSec  = $bytesPerSec
            ParentVS     = ''
            Weight       = ''
        }
    }
    catch {
        throw "Failed to get LoadMaster system stats for dashboard: $($_.Exception.Message)"
    }

    # VS + RS data
    try {
        $vsResp = Invoke-LoadMasterAPI @apiSplat -Command 'listvs'
        if ($vsResp.VS) {
            foreach ($vs in @($vsResp.VS)) {
                $vsIndex = "$($vs.Index)"
                $vsNick = if ($vs.NickName) { "$($vs.NickName)" } else { '' }
                $vsAddr = if ($vs.VSAddress) { "$($vs.VSAddress)" } else { '' }
                $vsPort = if ($vs.VSPort) { "$($vs.VSPort)" } else { '' }
                $vsLabel = if ($vsNick) { $vsNick } else { "${vsAddr}:${vsPort}" }
                $vsStatus = if ($vs.Status) { "$($vs.Status)" } else { 'Unknown' }

                $rows += [PSCustomObject]@{
                    Type         = 'Virtual Service'
                    Name         = $vsLabel
                    Address      = $vsAddr
                    Port         = $vsPort
                    Status       = $vsStatus
                    Version      = ''
                    CPU          = ''
                    Memory       = ''
                    ActiveConns  = if ($null -ne $vs.ActiveConns) { "$($vs.ActiveConns)" } else { 'N/A' }
                    TotalConns   = if ($null -ne $vs.TotalConns) { "$($vs.TotalConns)" } else { 'N/A' }
                    TPS          = if ($null -ne $vs.ConnsPerSec) { "$($vs.ConnsPerSec)" } else { 'N/A' }
                    SSL_TPS      = ''
                    BytesPerSec  = ''
                    ParentVS     = ''
                    Weight       = ''
                }

                # Get RS for this VS
                try {
                    $vsDetail = Invoke-LoadMasterAPI @apiSplat -Command 'showvs' -Params @{ vs = $vsIndex }
                    if ($vsDetail.Rs) {
                        foreach ($rs in @($vsDetail.Rs)) {
                            $rsAddr = if ($rs.Addr) { "$($rs.Addr)" } else { '' }
                            $rsPort = if ($rs.Port) { "$($rs.Port)" } else { '' }
                            $rsStatus = if ($rs.Status) { "$($rs.Status)" } else { 'Unknown' }
                            $rsWeight = if ($null -ne $rs.Weight) { "$($rs.Weight)" } else { '' }

                            $rows += [PSCustomObject]@{
                                Type         = 'Real Server'
                                Name         = "${rsAddr}:${rsPort}"
                                Address      = $rsAddr
                                Port         = $rsPort
                                Status       = $rsStatus
                                Version      = ''
                                CPU          = ''
                                Memory       = ''
                                ActiveConns  = if ($null -ne $rs.ActiveConns) { "$($rs.ActiveConns)" } else { 'N/A' }
                                TotalConns   = if ($null -ne $rs.Conns) { "$($rs.Conns)" } else { 'N/A' }
                                TPS          = ''
                                SSL_TPS      = ''
                                BytesPerSec  = ''
                                ParentVS     = $vsLabel
                                Weight       = $rsWeight
                            }
                        }
                    }
                }
                catch {
                    throw "Could not get LoadMaster details for VS ${vsIndex}: $($_.Exception.Message)"
                }
            }
        }
    }
    catch {
        throw "Failed to get LoadMaster VS data for dashboard: $($_.Exception.Message)"
    }

    # Generate HTML using dynamic dashboard if available
    $dynDashFunc = Get-Command -Name 'Export-DynamicDashboardHtml' -ErrorAction SilentlyContinue
    if ($dynDashFunc) {
        Export-DynamicDashboardHtml -Data $rows `
            -ReportTitle $Title `
            -OutputPath $OutputPath `
            -StatusField 'Status'
        Write-Host "  Dashboard saved: $OutputPath" -ForegroundColor Green
    }
    else {
        # Fallback: simple HTML table
        $htmlRows = $rows | ConvertTo-Html -Fragment
        $html = @"
<!DOCTYPE html>
<html><head><title>$Title</title>
<style>body{font-family:Arial,sans-serif;margin:20px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ddd;padding:8px;text-align:left}th{background:#4a90d9;color:#fff}tr:nth-child(even){background:#f2f2f2}</style>
</head><body><h1>$Title</h1><p>Generated: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')</p>
$htmlRows
</body></html>
"@
        $html | Out-File -FilePath $OutputPath -Encoding utf8 -Force
        Write-Host "  Dashboard saved: $OutputPath" -ForegroundColor Green
    }
}

# SIG # Begin signature block
# MIImYwYJKoZIhvcNAQcCoIImVDCCJlACAQExCzAJBgUrDgMCGgUAMGkGCisGAQQB
# gjcCAQSgWzBZMDQGCisGAQQBgjcCAR4wJgIDAQAABBAfzDtgWUsITrck0sYpfvNR
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQU5EspD9vszRlVy+3DG+F0HLhy
# zAGggh+aMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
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
# gjcCARUwIwYJKoZIhvcNAQkEMRYEFNFQ30k3boEN0+cXwLgVgqtNz7uuMA0GCSqG
# SIb3DQEBAQUABIICALtFxvU/hZjdJUo54ZtJjk4KK097ie0cSZTux9lqudDhrvBU
# huWfmZyHsapLoEqlhlGkiDzp8zoXitlhekwaAmD8vWFLudsMzyZhYWLJX/d0yJ8A
# 91L1ZTsMnihSCyB2KZJABBHo3Eq6PrxMlRjcFeKybM9Hfl4yT6ZdVO4Ncezy3L1y
# Kthk+egkKWcqNLNYxwvIemc2bdO/zx8fsDgPM0JCuX4xxhkqHbvfGHuZepihsowo
# klZOA8QHV0atAZdWvsilI8O7NlMm1fk1VLV0PipU/5Bx5JyuE7wEO79zvH612zj9
# MGQYK6/y/FSrlO+3xjVrQ8KtU0oxgQZIc1gMJdw5yZ1yyRsoLoBcWnczpB9LF3P/
# +Dgj88vdSLX7zwe8mPNbvaICJdNWsAugUZn6aWpZKAvWT8AXIk4v46eAcBpc/6kt
# q5IJSOtAquk7pOazHEDz4LRMtqkILbp3qt2lqP0iSXxfwlZCjkGjAA4vVbt7Q34v
# u5/oC4LniFZA6frGE9u8RoRRl/fbPMLh4vFinuxQn8gzIaAyvwVihboAon6h94Eh
# xGMDgQrpOWExJE68c4C6LU7BwGdJlz2bjt2eXRLpLaSNeR3Z10gB/46kTGOx8bPd
# ID9cJfTnPjBiXtLuugygEzXdMeBnJPkZiLH6zC6CKwfFWrzVIZkg1zasgPs8oYID
# JjCCAyIGCSqGSIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+
# RU7bww+P+ZIYNTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG
# 9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTIxMjAwMTQyNVowLwYJKoZIhvcNAQkE
# MSIEICjiMhSPZgVzNWC0sd8HYrqU2NafPLDhfZugQnjY0YOCMA0GCSqGSIb3DQEB
# AQUABIICAJRVQXpFigCtNgnsWHixISyQTvvmP4KTWYC2EAc9MO/aebCL2zAABFG6
# dRU1RCTiLVsC8dvL0zg4zrpGmLhxtcCnsiu2/ky4MIuuZmf8L7pNtMseOp5U17AE
# QlxqUZBuxfW/VoDNXSD0PvHI2EhpeqkniKtqrB0Ub3Uhw9/au8CIujS1RK7eVj43
# HNx1PGpWQYrL9EOtEViVeKCIJEq/PVDGZmLQbCxZ2bGh8YFX5D+KwrZHXoSVbEnL
# t8ENhQv2gWk4Z+qh0OvaYCGVzcgKOC38YRJoODrdIpsSQOUG1hzFEOHKqqD/tmBz
# verrKEEeA2tkjW8oym9cRMBwhaOq4JSJeCRvTv9LlPcdksqnXaS82KCCePW1JBfu
# rolR4s3Mia7rerde6mxvLCC4L0U9fLX+QPbzUfTfewa/X44u2owCW1GKpzcFxiRu
# +RWQlFi6IgPp/th6rbObzBNx/3nrfUW/kAOUdCwVLUiG3cvM2/OrHP7kX/t0NIQu
# aSOWWPp2NV1Mzy/0TBs34GfcpR/qd89KFoqJuc3Me43zUe8p1e/Nlab9KU9wjuNz
# g5y70XOG9MM0+XjyQMnTBXvX/jArRTFV7wxpA1K4U5MHTmFGzSkp98tEhmSG3kie
# +UY1G/qAu7Fi5UI0g2lbW8zGwymu4/yCFzHGRqRJYAOZLcpDCAje
# SIG # End signature block
