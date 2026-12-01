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

    if (-not $global:WhatsUpServerBaseURI -or -not (Get-Command -Name 'Get-WUGAPIResponse' -ErrorAction SilentlyContinue)) {
        throw 'A WUG connection and Get-WUGAPIResponse are required.'
    }
    $names = @{}; $markers = @{}
    foreach ($planned in $DevicePlan) {
        if ([string]::IsNullOrWhiteSpace([string]$planned.Identity) -or
            [string]::IsNullOrWhiteSpace([string]$planned.WUGName) -or
            [string]::IsNullOrWhiteSpace([string]$planned.Address) -or
            $planned.OwnershipMarker -cnotmatch '^WUGDiscovery\.LoadMaster/v1/[A-Za-z0-9_-]{43}$' -or
            $names.ContainsKey([string]$planned.WUGName) -or $markers.ContainsKey([string]$planned.OwnershipMarker)) {
            throw 'The proposed LoadMaster device plan has invalid or duplicate names or markers.'
        }
        $names[[string]$planned.WUGName] = $planned
        $markers[[string]$planned.OwnershipMarker] = $planned
    }

    function Get-LoadMasterWUGPages {
        param([string]$Uri, [switch]$DeviceList)
        $items = [System.Collections.Generic.List[object]]::new()
        $seen = @{}; $pageId = $null
        do {
            $pageUri = $Uri
            if ($pageId) { $pageUri += '&pageId=' + [uri]::EscapeDataString($pageId) }
            $response = Get-WUGAPIResponse -Uri $pageUri -Method GET -MaxRetries 0 -ErrorAction Stop
            if (-not $response -or $response.success -eq $false -or
                @($response.errors | Where-Object { $_ }).Count -or
                -not $response.PSObject.Properties['data'] -or $null -eq $response.data -or
                @($response.data.errors | Where-Object { $_ }).Count -or
                -not $response.paging -or -not $response.paging.PSObject.Properties['size']) {
                throw 'WUG returned an invalid or failed device inventory response.'
            }
            if ($DeviceList) {
                if (-not $response.data.PSObject.Properties['devices'] -or $response.data.devices -isnot [array]) {
                    throw 'WUG returned an incomplete device inventory page.'
                }
                $page = @($response.data.devices)
            }
            else {
                if ($response.data -isnot [array]) { throw 'WUG returned an invalid device attribute page.' }
                $page = @($response.data)
            }
            $size = 0
            if (-not [int]::TryParse([string]$response.paging.size, [ref]$size) -or $size -ne $page.Count -or
                @($page | Where-Object { $null -eq $_ }).Count) {
                throw 'WUG returned an inconsistent device inventory page.'
            }
            foreach ($item in $page) { $items.Add($item) }
            $pageId = [string]$response.paging.nextPageId
            if ($pageId) {
                if ($seen.ContainsKey($pageId) -or $seen.Count -ge 10000) { throw 'WUG device inventory pagination is incomplete or repeated.' }
                $seen[$pageId] = $true
            }
        } while ($pageId)
        return $items.ToArray()
    }

    $devices = @(Get-LoadMasterWUGPages -Uri "$($global:WhatsUpServerBaseURI)/api/v1/device-groups/-1/devices/-?view=basic&returnHierarchy=true&limit=250" -DeviceList)
    $ids = @{}; $nameMatches = @{}; $markerMatches = @{}
    foreach ($device in $devices) {
        $id = 0
        if (-not [int]::TryParse([string]$device.id, [ref]$id) -or $id -le 0 -or
            $ids.ContainsKey([string]$id) -or [string]::IsNullOrWhiteSpace([string]$device.name) -or
            [string]::IsNullOrWhiteSpace([string]$device.networkAddress)) {
            throw 'WUG returned an invalid or duplicate device in its accessible inventory.'
        }
        $ids[[string]$id] = $true
        if ($names.ContainsKey([string]$device.name)) {
            if ($nameMatches.ContainsKey([string]$device.name)) { throw "Duplicate WUG device name '$($device.name)'." }
            $nameMatches[[string]$device.name] = $device
        }
        $attrs = @(Get-LoadMasterWUGPages -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$id/attributes/-?names=DiscoveryHelper.LoadMaster.Identity&limit=250")
        if ($attrs.Count -gt 1) { throw "WUG device $id has multiple LoadMaster ownership attributes." }
        if ($attrs.Count -eq 1) {
            if ($attrs[0].name -cne 'DiscoveryHelper.LoadMaster.Identity' -or
                [string]::IsNullOrWhiteSpace([string]$attrs[0].value)) {
                throw "WUG device $id has an invalid LoadMaster ownership attribute."
            }
            $marker = [string]$attrs[0].value
            if ($markers.ContainsKey($marker)) {
                if ($markerMatches.ContainsKey($marker)) { throw 'A LoadMaster ownership marker is present on multiple WUG devices.' }
                $markerMatches[$marker] = $device
                if ($marker -cne $markers[$marker].OwnershipMarker) { throw "WUG device $id has a modified LoadMaster ownership marker." }
            }
        }
    }

    $result = [System.Collections.Generic.List[object]]::new()
    foreach ($planned in $DevicePlan) {
        $byName = $nameMatches[[string]$planned.WUGName]
        $byMarker = $markerMatches[[string]$planned.OwnershipMarker]
        if (($byName -and -not $byMarker) -or ($byMarker -and -not $byName) -or
            ($byName -and ([string]$byName.id -ne [string]$byMarker.id -or
                $byName.name -cne $planned.WUGName -or $byName.networkAddress -ine $planned.Address))) {
            throw "WUG device ownership, name, or address conflicts with '$($planned.Identity)'."
        }
        $result.Add([pscustomobject]@{
            Identity = $planned.Identity; DeviceType = $planned.DeviceType; Address = $planned.Address
            WUGName = $planned.WUGName; OwnershipMarker = $planned.OwnershipMarker
            MonitorCount = $planned.Items.Count
            Match = if ($byName) { 'Existing' } else { 'NotFound' }
            DeviceId = if ($byName) { [int]$byName.id } else { $null }
        })
    }
    return $result.ToArray()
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
                $rsStatsMap[$rsKey] = @{ Metrics = $rMetrics }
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
                $expectedRSCount -lt 0 -or $expectedRSCount -ne $rsArray.Count) {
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
                    if ($subVSIndex -notmatch '^\d+$' -or $subVSIdentityCounts[$subVSIndex] -ne 1 -or
                        $vsIdentityCounts.ContainsKey($subVSIndex)) {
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

                    $subVSShowUrl = "${monBaseUrl}?cmd=showvs&vs=${subVSIndex}${authSuffix}"
                    $rsSources.Add(@{ Index = $subVSIndex; Label = $subVSLabel; Url = $subVSShowUrl; Entries = $subRSArray })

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
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBP7O/GtTsAxyq9
# 9MV6hXHmFSQCdJzAEGxXkGYIyypDlKCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAx
# KJZcp4uvHvZntH1dmsh2fH501+0gZFY3+1AjwBJmMzANBgkqhkiG9w0BAQEFAASC
# AgCOLCi4st7IET+PqiVOmuw5WeyhU3ZgFgf+qsu+RFYDz8bGNW5AEAONpynna+1M
# H5qWP1LeNa30bQPXFCf8nNzb+dbKBXnFc4eylS1PYNAxqyo2x2tty6HkocFD7eC/
# rP8gHq4I3MWAyA6SBBOP3viRabKFkLFHxP0mPg3SwXf0TGit7PKyvlCudsPfTwJz
# UMAe3RD3dCSGQd1SyTG/DIcQIdKETuOKBKi3NxbxhzSjCjF0hdmGq9EyV9bgy3al
# VPTVwR6JpTvab/4V6y7MrH74rF263G/H3ZyHLOXyGKXb5QEVjAvgbfNpARpYKjS6
# zPA5GcAM7axMCaYbYcRiL2GgyFkarZiT1m7uNAiMUkMWQcEEqgCefO5VllqbIqQL
# 9cro+6x8QhDhA7gqIbtKjmo0nKCHucGw8QRy6RCF3MOFP4KYuiGBYBxyJCtXoI5g
# wnhFqttEwXhG1k1BEDzw6B01JMyp1OoOTl9l0R8MxiP6/kf3xAjZ4bLyqYInMC28
# Ny5t2ya3Lt07+Ha3e/7SoyFlLdgJjPwXmiBcrKIkvgpCerX9SVGzZnW9GkKCQiTx
# FrAmjZ5HcmEgeH6Hu7O2uumGONjhZJRFgYNolTe68fTk3FnGDmvXHW6TaagHoUoD
# jnwPDDUZnlaz+1V64LJjouH1jdiima70zHLz5E2IWcEsf6GCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjExMzAyMzE5MTZaMC8GCSqGSIb3DQEJBDEiBCC4jNN/g5eB
# YhCdoawN1exsHzN6vfd0a2EeEs7CNBj8EzANBgkqhkiG9w0BAQEFAASCAgCGf7NF
# 6StLTWy8uQFGApIsxrC1zZEjKe4ai3omlfBNza+2eOFh8Rj61XUNTxHx9tzdWDXG
# TV5S7XAU+bbW5KyMTz7Tamy7sR6RN7D1PpIUJe3tc24kcubvnxkfZQDN13KJ+OWC
# AVciWxcCR6bUZDu7cIPvC0Zl/WjdplfcaPDvbXGNZ4Kqj9YeaWCUJ7lZFupf3JUi
# ZKekXw2rtguQ4zkWzx7Ho27qgArO0gEqKh8zEUCQmpv9zvxXFn2gGbLMn8nVnEUU
# fR+db4PFSqz2VJUjWr+98elfA3YnZHfZMbe4wcHs+tGX/2F3UqNAqljhuVFtn49D
# +6Skn+Wo+eHTrvE0eKtPI2NXt0m/2/bXNb0EPUKoDV5MKR42IBKeMMrGn7PTi3uY
# 2LNLnYNiAvCuZp7raRUo+dhGWx7KL0tb72jPi3IO9ymrgZdRLvb6BmOeVnN2fbra
# 7HDgVQaNjicnauVJsk2yFbXPiMUP+Xxldo8L/bPzwmoqv15QrHaLL+/wFfbk/JV7
# CwA4idYDZ7Hr66mVM461+4jPY5/3uBgXgUkE0S5nBt/SU09Ny4JlKPI2k+o2fevr
# HIVEH56VLD39887S3swj69HSP64kecN8bQN+K0E7yJHAEuF5iZocSUrFHxcBqMiB
# mx+8O1l7E/cpzJHgnTz5KKhb1kQ+BY5+8Xt9mg==
# SIG # End signature block
