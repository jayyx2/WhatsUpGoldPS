<#
.SYNOPSIS
    GCP discovery provider for Google Cloud infrastructure monitoring.

.DESCRIPTION
    Registers a GCP discovery provider that uses gcloud CLI and GCP REST
    APIs to discover Compute Engine VMs, Cloud SQL instances, and load
    balancer forwarding rules, then builds a monitor plan.

    Active Monitors (up/down):
      - Per-VM instance status via Compute Engine API
      - Per-Cloud SQL instance state via sqladmin API

    Performance Monitors (stats over time):
      - VM CPU utilization via Cloud Monitoring API
      - Cloud SQL connections, CPU, memory via monitoring

    Authentication:
      GCP uses a service account JSON key file. The gcloud CLI is required
      to activate the account and obtain bearer tokens for REST API calls.

    Prerequisites:
      1. gcloud CLI installed and in PATH
      2. Service account JSON key file with Compute Viewer + Monitoring Viewer roles
      3. Device attribute 'DiscoveryHelper.GCP' = 'true'

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Requires: DiscoveryHelpers.ps1 loaded first, gcloud CLI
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

# Load GCP helpers
$gcpHelperPath = Join-Path (Split-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) -Parent) 'gcp\GCPHelpers.ps1'
if (Test-Path $gcpHelperPath) {
    . $gcpHelperPath
}

# ============================================================================
# GCP Discovery Provider
# ============================================================================

function Get-GCPDiscoveryDevicePlan {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][object[]]$Plan)

    $devicePlan = [ordered]@{}
    foreach ($item in $Plan) {
        $attrs = $item.Attributes
        $type = $attrs['GCP.DeviceType']
        $project = [string]$attrs['GCP.Project']
        switch ($type) {
            'VM' {
                $identity = [string]$attrs['GCP.VMId']
                $name = $attrs['GCP.VMName']
                $key = "${project}:vm:${identity}"
            }
            'CloudSQL' {
                $identity = [string]$attrs['GCP.SQLName']
                $name = $identity
                $key = "${project}:sql:${identity}"
            }
            'ForwardingRule' {
                $identity = [string]$attrs['GCP.FwdRuleName']
                $region = [string]$attrs['GCP.FwdRegion']
                if ([string]::IsNullOrWhiteSpace($region)) { throw 'GCP forwarding rule is missing its region.' }
                $name = $identity
                $key = "${project}:fwd:${region}:${identity}"
            }
            default { continue }
        }
        if ([string]::IsNullOrWhiteSpace($project) -or [string]::IsNullOrWhiteSpace($identity) -or
            [string]::IsNullOrWhiteSpace([string]$name)) {
            throw "GCP $type resource is missing its project, identity, or name."
        }
        if (-not $devicePlan.Contains($key)) {
            $devicePlan[$key] = @{
                Name = $name
                IP = $attrs['GCP.IPAddress']
                Type = $type
                Attrs = $attrs
                Items = [System.Collections.ArrayList]@()
            }
        }
        [void]$devicePlan[$key].Items.Add($item)
    }
    return ,$devicePlan
}

function Assert-GCPDiscoveryMonitorNames {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][object[]]$Plan)

    $names = @{}
    foreach ($item in $Plan) {
        if ($item.ItemType -ne 'ActiveMonitor') { continue }
        $name = [string]$item.Name
        if ([string]::IsNullOrWhiteSpace($name)) { throw 'GCP active monitor is missing its name.' }
        if ($names.ContainsKey($name)) {
            throw "GCP monitor name '$name' is ambiguous across discovery resources; no WUG changes were made."
        }
        $names[$name] = $true
    }
}

function Get-GCPWUGDevicePlan {
    <#
    .SYNOPSIS
        Builds stable, credential-backed WUG device and monitor proposals.
    #>
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][PSCustomObject[]]$Plan)

    $sourceDevices = Get-GCPDiscoveryDevicePlan -Plan $Plan
    $groupedCount = 0
    foreach ($source in $sourceDevices.Values) { $groupedCount += $source.Items.Count }
    if ($groupedCount -ne $Plan.Count) { throw 'The GCP push plan contains unsupported resource types.' }
    $devices = [System.Collections.Generic.List[object]]::new()
    $uniqueItems = @{}
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        foreach ($key in $sourceDevices.Keys) {
            $source = $sourceDevices[$key]
            $attrs = $source.Attrs
            $project = [string]$attrs['GCP.Project']
            if ($project -cnotmatch '^[a-z][a-z0-9-]{4,28}[a-z0-9]$') {
                throw 'GCP push requires valid project IDs.'
            }
            $resourceName = [string]$source.Name
            if ($resourceName -cnotmatch '^[a-z](?:[-a-z0-9]*[a-z0-9])?$') {
                throw "GCP resource '$resourceName' has an invalid name."
            }
            $resourcePath = $null
            $comparison = '[]'
            switch ($source.Type) {
                'VM' {
                    $zone = [string]$attrs['GCP.Zone']
                    $vmId = [string]$attrs['GCP.VMId']
                    if ($zone -cnotmatch '^[a-z0-9-]+$' -or $vmId -cnotmatch '^[0-9]+$') {
                        throw "GCP VM '$resourceName' has an invalid zone or identity."
                    }
                    $resourcePath = "https://compute.googleapis.com/compute/v1/projects/$project/zones/$zone/instances/$resourceName"
                    $expectedKey = "GCP:${project}:vm:${vmId}:active:health"
                    $comparison = "[{`"JsonPathQuery`":`"['status']`",`"AttributeType`":1,`"ComparisonType`":3,`"CompareValue`":`"RUNNING`"}]"
                }
                'CloudSQL' {
                    $resourcePath = "https://sqladmin.googleapis.com/v1/projects/$project/instances/$resourceName"
                    $expectedKey = "GCP:${project}:sql:${resourceName}:active:health"
                    $comparison = "[{`"JsonPathQuery`":`"['state']`",`"AttributeType`":1,`"ComparisonType`":3,`"CompareValue`":`"RUNNABLE`"}]"
                }
                'ForwardingRule' {
                    $region = [string]$attrs['GCP.FwdRegion']
                    if ($region -cnotmatch '^[a-z0-9-]+$') { throw "GCP forwarding rule '$resourceName' has an invalid region." }
                    $scope = if ($region -ceq 'global') { 'global' } else { "regions/$region" }
                    $resourcePath = "https://compute.googleapis.com/compute/v1/projects/$project/$scope/forwardingRules/$resourceName"
                    $expectedKey = "GCP:${project}:fwd:${region}:${resourceName}:active:health"
                }
                default { throw "Unsupported GCP device type '$($source.Type)'." }
            }
            $address = [string]$source.IP
            if (-not $address) { $address = '0.0.0.0' }
            $parsedAddress = $null
            if (-not [Net.IPAddress]::TryParse($address, [ref]$parsedAddress) -or
                $parsedAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
                throw "GCP resource '$resourceName' requires an IPv4 address."
            }
            $identity = "GCP:$key"
            $hash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($identity.ToLowerInvariant()))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
            $deviceName = "GCP $($source.Type) [$hash]"
            $marker = "WUGDiscovery.GCP/v1/$hash"
            $monitors = [System.Collections.Generic.List[object]]::new()
            foreach ($item in $source.Items) {
                if ($item.ProviderName -ne 'GCP' -or $item.ItemType -ne 'ActiveMonitor' -or $item.MonitorType -ne 'RestApi' -or
                    $item.DeviceIP -cne $project -or $item.Attributes['GCP.Project'] -cne $project -or
                    $item.UniqueKey -cne $expectedKey -or $uniqueItems.ContainsKey([string]$item.UniqueKey)) {
                    throw "GCP resource '$resourceName' has an invalid or duplicate monitor identity."
                }
                $uniqueItems[[string]$item.UniqueKey] = $true
                $monitor = $item.PSObject.Copy()
                $monitor.Name = "GCP $($source.Type) Health [$hash]"
                $monitor.MonitorParams = @{
                    RestApiUrl = $resourcePath
                    RestApiMethod = 'GET'
                    RestApiTimeoutMs = 15000
                    RestApiUseAnonymous = '0'
                    RestApiComparisonList = $comparison
                    RestApiDownIfResponseCodeIsIn = '[401,403,404,500,502,503]'
                }
                $monitors.Add($monitor)
            }
            if ($monitors.Count -ne 1) { throw "GCP resource '$resourceName' must have exactly one health monitor." }
            $devices.Add([pscustomobject]@{
                Identity = $identity; DeviceType = $source.Type; Address = $address
                WUGName = $deviceName; OwnershipMarker = $marker; Items = $monitors
            })
        }
    }
    finally { $sha.Dispose() }
    return $devices.ToArray()
}

function Invoke-GCPWUGProvision {
    <#
    .SYNOPSIS
        Provisions GCP devices using an existing WUG OAuth2 REST credential.
    #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][PSCustomObject[]]$Plan,
        [Parameter(Mandatory = $true)][ValidateRange(1, 2147483647)][int]$WUGRestCredentialId
    )

    function Get-GCPWUGAssignments {
        param([int]$DeviceId)
        $entries = [System.Collections.Generic.List[object]]::new()
        $pageId = $null; $seen = @{}
        do {
            $uri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$DeviceId/monitors/-?view=status&type=active&enabledOnly=false&limit=250"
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

    function Assert-GCPWUGDeviceCredential {
        param([int]$DeviceId)
        $response = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$DeviceId/credentials/-?type=restapi&view=basic" -Method GET -MaxRetries 0 -ErrorAction Stop
        if (-not $response -or $response.success -eq $false -or @($response.errors | Where-Object { $_ }).Count -or
            $response.data -isnot [array] -or @($response.data).Count -ne 1 -or
            [string]$response.data[0].id -ne [string]$WUGRestCredentialId) {
            throw "WUG device $DeviceId does not have the selected REST credential."
        }
    }

    $devicePlan = @(Get-GCPWUGDevicePlan -Plan $Plan)
    if (-not $devicePlan.Count) { throw 'The GCP push plan is empty.' }
    $credential = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/credentials/$WUGRestCredentialId`?view=details" -Method GET -MaxRetries 0 -ErrorAction Stop
    $authTypes = @($credential.data.propertyBags | Where-Object { $_.name -ceq 'CredRestAPI:Authtype' })
    if (-not $credential -or $credential.success -eq $false -or @($credential.errors | Where-Object { $_ }).Count -or
        [string]$credential.data.id -ne [string]$WUGRestCredentialId -or $credential.data.type -ne 'rest api' -or
        $authTypes.Count -ne 1 -or [string]$authTypes[0].value -cne '1') {
        throw "WUG credential $WUGRestCredentialId is not a verified OAuth2 REST credential."
    }
    $matches = @(Get-WUGDiscoveryOwnedDeviceMatches -DevicePlan $devicePlan `
        -AttributeName 'DiscoveryHelper.GCP.Identity' -MarkerPrefix 'WUGDiscovery.GCP/v1/')
    $byIdentity = @{}
    foreach ($match in $matches) { $byIdentity[$match.Identity] = $match }
    $library = Get-WUGMonitorLibraryMap -Type active -AsObject -RejectDuplicateNames
    foreach ($device in $devicePlan) {
        $item = $device.Items[0]
        if ($library.ContainsKey($item.Name)) {
            if ($library[$item.Name].name -cne $item.Name) { throw "WUG monitor '$($item.Name)' has a conflicting name." }
            Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $library[$item.Name]
        }
        $match = $byIdentity[$device.Identity]
        if (-not $match) { throw "WUG did not return a match result for '$($device.Identity)'." }
        if ($match.Match -eq 'Existing') {
            Assert-GCPWUGDeviceCredential -DeviceId $match.DeviceId
            $assignments = @(Get-GCPWUGAssignments -DeviceId $match.DeviceId)
            $known = if ($library.ContainsKey($item.Name)) { $library[$item.Name] } else { $null }
            $monitorId = if ($known.id) { $known.id } else { $known.monitorId }
            $assigned = @($assignments | Where-Object {
                $_.monitorTypeName -ieq $item.Name -or ($monitorId -and [string]$_.monitorTypeId -eq [string]$monitorId)
            })
            if ($assigned.Count -gt 1 -or ($assigned.Count -eq 1 -and
                (-not $known -or [string]$assigned[0].monitorTypeId -ne [string]$monitorId -or
                    $assigned[0].monitorTypeName -cne $item.Name -or $assigned[0].enabled -ne $true -or
                    $assigned[0].active.comment -cne $device.OwnershipMarker))) {
                throw "WUG has an ambiguous or unowned assignment for '$($item.Name)'."
            }
        }
    }
    if (-not $PSCmdlet.ShouldProcess('GCP plan', 'Create or reuse WUG devices and REST monitors')) {
        return [pscustomobject]@{ Planned = $true; DevicesCreated = 0; MonitorsCreated = 0; AssignmentsCreated = 0 }
    }

    $createdDevices = 0; $createdMonitors = 0; $createdAssignments = 0
    try {
        foreach ($device in $devicePlan) {
            $item = $device.Items[0]
            if ($library.ContainsKey($item.Name)) { continue }
            $params = @{ Type = 'RestApi'; Name = $item.Name; Confirm = $false; ErrorAction = 'Stop' }
            foreach ($name in $item.MonitorParams.Keys) { $params[$name] = $item.MonitorParams[$name] }
            $id = Add-WUGActiveMonitor @params
            $parsedId = 0
            if (-not [int]::TryParse([string]$id, [ref]$parsedId) -or $parsedId -le 0) {
                throw "WUG did not confirm creation of monitor '$($item.Name)'."
            }
            $createdMonitors++
        }
        $library = Get-WUGMonitorLibraryMap -Type active -AsObject -RejectDuplicateNames
        foreach ($device in $devicePlan) {
            $item = $device.Items[0]
            if (-not $library.ContainsKey($item.Name) -or $library[$item.Name].name -cne $item.Name) {
                throw "WUG monitor '$($item.Name)' is missing after creation."
            }
            Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $library[$item.Name]
        }
        foreach ($device in $devicePlan) {
            $match = $byIdentity[$device.Identity]
            if ($match.Match -eq 'Existing') { $deviceId = [int]$match.DeviceId }
            else {
                $recheck = @(Get-WUGDiscoveryOwnedDeviceMatches -DevicePlan @($device) `
                    -AttributeName 'DiscoveryHelper.GCP.Identity' -MarkerPrefix 'WUGDiscovery.GCP/v1/')
                if ($recheck.Count -ne 1 -or $recheck[0].Match -ne 'NotFound') {
                    throw "WUG device '$($device.WUGName)' appeared or could not be rechecked."
                }
                $attrs = @(@{ name = 'DiscoveryHelper.GCP.Identity'; value = $device.OwnershipMarker })
                foreach ($entry in $device.Items[0].Attributes.GetEnumerator()) {
                    if ($null -ne $entry.Value -and -not [string]::IsNullOrWhiteSpace([string]$entry.Value)) {
                        $attrs += @{ name = [string]$entry.Key; value = [string]$entry.Value }
                    }
                }
                $created = Add-WUGDeviceTemplate -displayName $device.WUGName -DeviceAddress $device.Address `
                    -Hostname $device.WUGName -Attributes $attrs -NoDefaultActiveMonitor -Confirm:$false -ErrorAction Stop
                if (-not $created -or @($created.errors | Where-Object { $_ }).Count -or -not $created.idMap) {
                    throw "WUG did not confirm creation of '$($device.WUGName)'."
                }
                $verified = @(Get-WUGDiscoveryOwnedDeviceMatches -DevicePlan @($device) `
                    -AttributeName 'DiscoveryHelper.GCP.Identity' -MarkerPrefix 'WUGDiscovery.GCP/v1/')
                if ($verified.Count -ne 1 -or $verified[0].Match -ne 'Existing' -or
                    @($created.idMap | Where-Object { [string]$_.resultId -eq [string]$verified[0].DeviceId }).Count -ne 1) {
                    throw "WUG could not verify new device '$($device.WUGName)'."
                }
                $deviceId = [int]$verified[0].DeviceId
                $createdDevices++
                $body = ConvertTo-Json -InputObject ([string]$WUGRestCredentialId) -Compress
                $assigned = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/credentials/-" `
                    -Method PUT -Body $body -MaxRetries 0 -ErrorAction Stop
                if (-not $assigned -or $assigned.success -eq $false -or
                    @($assigned.errors | Where-Object { $_ }).Count -or @($assigned.data.errors | Where-Object { $_ }).Count -or
                    $assigned.data.success -eq $false -or ($null -ne $assigned.data.successful -and $assigned.data.successful -ne 1)) {
                    throw "WUG did not confirm credential assignment for device $deviceId."
                }
                Assert-GCPWUGDeviceCredential -DeviceId $deviceId
            }
            $item = $device.Items[0]
            $monitor = $library[$item.Name]
            $monitorId = if ($monitor.id) { [int]$monitor.id } else { [int]$monitor.monitorId }
            $existing = @(Get-GCPWUGAssignments -DeviceId $deviceId | Where-Object { [string]$_.monitorTypeId -eq [string]$monitorId })
            if ($existing.Count -gt 1 -or ($existing.Count -eq 1 -and
                ($existing[0].monitorTypeName -cne $item.Name -or $existing[0].enabled -ne $true -or
                    $existing[0].active.comment -cne $device.OwnershipMarker))) {
                throw "WUG has an ambiguous or unowned assignment for '$($item.Name)'."
            }
            if ($existing.Count -eq 1) { continue }
            $body = @{ type = 'active'; monitorTypeId = [string]$monitorId; isGlobal = $true; enabled = $true
                active = @{ comment = $device.OwnershipMarker; pollingIntervalSeconds = 300 } }
            $result = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/monitors/-" `
                -Method POST -Body (ConvertTo-Json -InputObject $body -Depth 6 -Compress) -MaxRetries 0 -ErrorAction Stop
            if (-not $result -or $result.success -eq $false -or @($result.errors | Where-Object { $_ }).Count -or
                @($result.data.errors | Where-Object { $_ }).Count -or $result.data.successful -ne 1) {
                throw "WUG did not confirm assignment of '$($item.Name)' to device $deviceId."
            }
            $readback = @(Get-GCPWUGAssignments -DeviceId $deviceId | Where-Object { [string]$_.monitorTypeId -eq [string]$monitorId })
            if ($readback.Count -ne 1 -or $readback[0].monitorTypeName -cne $item.Name -or
                $readback[0].active.comment -cne $device.OwnershipMarker -or $readback[0].enabled -ne $true) {
                throw "WUG did not persist assignment of '$($item.Name)' to device $deviceId."
            }
            $createdAssignments++
        }
    }
    catch {
        throw "GCP provisioning stopped after $createdDevices devices, $createdMonitors monitors, and $createdAssignments assignments; WUG may be partially changed. $($_.Exception.Message)"
    }
    return [pscustomobject]@{ Planned = $false; DevicesCreated = $createdDevices; MonitorsCreated = $createdMonitors; AssignmentsCreated = $createdAssignments }
}

Register-DiscoveryProvider -Name 'GCP' `
    -MatchAttribute 'DiscoveryHelper.GCP' `
    -AuthType 'BearerToken' `
    -DefaultPort 443 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $false `
    -DiscoverScript {
        param($ctx)

        $items = @()
        $cred = $ctx.Credential
        $strict = [bool]($ctx.Options -and $ctx.Options.RequireCompletePush)

        # Get bearer token and project
        $token = $null
        $project = $null

        if ($cred.AccessToken) {
            $token = $cred.AccessToken
        }
        elseif ($cred.KeyFilePath) {
            # Activate service account and get token
            try {
                Connect-GCPAccount -KeyFilePath $cred.KeyFilePath -Project $cred.Project
                $token = Get-GCPAccessToken
            }
            catch {
                if ($strict) { throw "GCP: Could not authenticate: $_" }
                Write-Warning "GCP: Could not authenticate: $_"
                return $items
            }
        }
        if (-not $token) {
            if ($strict) { throw 'GCP: Strict discovery requires an access token.' }
            Write-Warning "GCP: No access token available."
            return $items
        }

        $project = if ($cred.Project) { $cred.Project } else { $ctx.DeviceIP }
        if ($strict -and [string]::IsNullOrWhiteSpace([string]$project)) {
            throw 'GCP: A project must be specified.'
        }
        if ($strict -and $cred.Project -and $ctx.DeviceIP -and $cred.Project -ne $ctx.DeviceIP) {
            throw 'GCP: The credential project does not match the requested project.'
        }
        $projectPath = [uri]::EscapeDataString([string]$project)
        $authHeaders = @{ Authorization = "Bearer $token" }
        $computeApi = 'https://compute.googleapis.com/compute/v1'
        $sqlApi     = 'https://sqladmin.googleapis.com/v1'

        # Buffer all pages before returning so an incomplete list is never used.
        function Get-GCPRESTPages {
            param([string]$Uri, [string]$ExpectedKind, [switch]$Aggregated)
            $pages = [System.Collections.Generic.List[object]]::new()
            $seenTokens = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::Ordinal)
            $nextToken = $null
            try {
            do {
                if ($pages.Count -ge 10000) { throw "GCP pagination limit exceeded for $Uri" }
                $pageUri = $Uri
                if ($nextToken) {
                    $separator = if ($Uri.Contains('?')) { '&' } else { '?' }
                    $pageUri = "${Uri}${separator}pageToken=$([uri]::EscapeDataString($nextToken))"
                }
                $page = Invoke-RestMethod -Uri $pageUri -Headers $authHeaders -Method GET -ErrorAction Stop
                if ($null -eq $page -or $page -is [array] -or $page -is [string] -or $page.error) {
                    throw "GCP returned an invalid page for $Uri"
                }
                if (-not $strict) { $pages.Add($page) }
                if ($strict -and $page.kind -cne $ExpectedKind) {
                    throw "GCP returned an unexpected page type for $Uri"
                }
                if ($strict -and ($page.unreachables -or $page.unreachable -or $page.warnings -or $page.partialSuccess -eq $true -or $page.truncated -eq $true)) {
                    throw "GCP returned an incomplete page for $Uri"
                }
                if ($strict -and $null -ne $page.items) {
                    if ($Aggregated -and ($page.items -is [array] -or $page.items -is [string] -or $page.items -is [ValueType])) {
                        throw "GCP returned invalid aggregated items for $Uri"
                    }
                    if (-not $Aggregated -and $page.items -isnot [array]) {
                        throw "GCP returned invalid list items for $Uri"
                    }
                }
                foreach ($warning in @($page.warning)) {
                    if ($strict -and $warning -and $warning.code -ne 'NO_RESULTS_ON_PAGE') {
                        throw "GCP returned an incomplete page warning for ${Uri}: $($warning.code)"
                    }
                }
                if ($strict -and $page.items -and $page.items -isnot [array]) {
                    foreach ($scope in $page.items.PSObject.Properties) {
                        if ($scope.Value.warning -and $scope.Value.warning.code -ne 'NO_RESULTS_ON_PAGE') {
                            throw "GCP could not enumerate scope $($scope.Name) for ${Uri}: $($scope.Value.warning.code)"
                        }
                    }
                }
                if ($strict) { $pages.Add($page) }
                $nextToken = $page.nextPageToken
                if ($null -ne $nextToken -and $nextToken -isnot [string]) {
                    throw "GCP returned an invalid page token for $Uri"
                }
                if ($nextToken) {
                    if ([string]::IsNullOrWhiteSpace($nextToken) -or -not $seenTokens.Add($nextToken)) {
                        throw "GCP returned a repeated or invalid page token for $Uri"
                    }
                }
            } while ($nextToken)
            }
            catch {
                if ($strict) { throw }
                Write-Warning "GCP: Pagination incomplete for ${Uri}: $_"
            }
            return $pages.ToArray()
        }

        Write-Host "  Discovering GCP project: $project" -ForegroundColor DarkGray

        # --- Compute Engine VMs ---
        Write-Host "  Querying Compute Engine instances..." -ForegroundColor DarkGray
        $vms = @()
        try {
            foreach ($resp in @(Get-GCPRESTPages -Aggregated -ExpectedKind 'compute#instanceAggregatedList' -Uri "${computeApi}/projects/${projectPath}/aggregated/instances")) {
                if ($resp.items) {
                    foreach ($zone in $resp.items.PSObject.Properties) {
                        if ($zone.Value.instances) {
                            $vms += @($zone.Value.instances)
                        }
                    }
                }
            }
        }
        catch {
            if ($strict) { throw "GCP: Could not list all VMs: $_" }
            Write-Warning "GCP: Could not list VMs: $_"
        }

        Write-Host "  Found $($vms.Count) VM instances" -ForegroundColor DarkGray

        foreach ($vm in $vms) {
            $vmName   = $vm.name
            $vmId     = $vm.id
            $vmStatus = $vm.status   # RUNNING, STOPPED, TERMINATED, etc.
            $vmZone   = ($vm.zone -split '/')[-1]
            $vmType   = ($vm.machineType -split '/')[-1]

            # Extract IPs
            $vmIp = $null
            $vmExtIp = $null
            if ($vm.networkInterfaces) {
                $nic = $vm.networkInterfaces | Select-Object -First 1
                if ($nic.networkIP) { $vmIp = $nic.networkIP }
                if ($nic.accessConfigs) {
                    $ac = $nic.accessConfigs | Where-Object { $_.natIP } | Select-Object -First 1
                    if ($ac) { $vmExtIp = $ac.natIP }
                }
            }
            $resolvedIp = if ($vmExtIp) { $vmExtIp } elseif ($vmIp) { $vmIp } else { $null }

            $vmAttrs = @{
                'DiscoveryHelper.GCP' = 'true'
                'GCP.Project'         = $project
                'GCP.VMName'          = $vmName
                'GCP.VMId'            = "$vmId"
                'GCP.Zone'            = $vmZone
                'GCP.MachineType'     = $vmType
                'GCP.Status'          = $vmStatus
                'GCP.DeviceType'      = 'VM'
                'Vendor'              = 'Google Cloud'
            }
            if ($resolvedIp) { $vmAttrs['GCP.IPAddress'] = $resolvedIp }

            # Active Monitor: VM status
            $vmSelfLink = $vm.selfLink
            $statusCompare = "[{`"JsonPathQuery`":`"['status']`",`"AttributeType`":1,`"ComparisonType`":3,`"CompareValue`":`"RUNNING`"}]"
            $items += New-DiscoveredItem `
                -Name "GCP VM Health - $vmName" `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams @{
                    RestApiUrl                    = $vmSelfLink
                    RestApiMethod                 = 'GET'
                    RestApiTimeoutMs              = 15000
                    RestApiUseAnonymous           = '0'
                    RestApiComparisonList         = $statusCompare
                    RestApiDownIfResponseCodeIsIn = '[401,403,404,500,502,503]'
                } `
                -UniqueKey "GCP:${project}:vm:${vmId}:active:health" `
                -Attributes $vmAttrs `
                -Tags @('gcp', 'vm', $vmName, $vmZone)
        }

        # --- Cloud SQL instances ---
        Write-Host "  Querying Cloud SQL instances..." -ForegroundColor DarkGray
        $sqlInstances = @()
        try {
            foreach ($sqlResp in @(Get-GCPRESTPages -ExpectedKind 'sql#instancesList' -Uri "${sqlApi}/projects/${projectPath}/instances")) {
                if ($sqlResp.items) { $sqlInstances += @($sqlResp.items) }
            }
        }
        catch {
            if ($strict) { throw "GCP: Could not list all Cloud SQL instances: $_" }
            Write-Verbose "GCP: Could not list Cloud SQL instances: $_"
        }

        Write-Host "  Found $($sqlInstances.Count) Cloud SQL instances" -ForegroundColor DarkGray

        foreach ($sql in $sqlInstances) {
            $sqlName    = $sql.name
            $sqlState   = $sql.state   # RUNNABLE, STOPPED, etc.
            $sqlTier    = if ($sql.settings.tier) { $sql.settings.tier } else { 'unknown' }
            $sqlVersion = if ($sql.databaseVersion) { $sql.databaseVersion } else { 'unknown' }
            $sqlRegion  = if ($sql.region) { $sql.region } else { 'unknown' }

            # Cloud SQL public IP
            $sqlIp = $null
            if ($sql.ipAddresses) {
                $pub = $sql.ipAddresses | Where-Object { $_.type -eq 'PRIMARY' } | Select-Object -First 1
                if ($pub) { $sqlIp = $pub.ipAddress }
            }

            $sqlAttrs = @{
                'DiscoveryHelper.GCP'  = 'true'
                'GCP.Project'          = $project
                'GCP.SQLName'          = $sqlName
                'GCP.SQLVersion'       = $sqlVersion
                'GCP.SQLTier'          = $sqlTier
                'GCP.SQLRegion'        = $sqlRegion
                'GCP.SQLState'         = $sqlState
                'GCP.DeviceType'       = 'CloudSQL'
                'Vendor'               = 'Google Cloud'
            }
            if ($sqlIp) { $sqlAttrs['GCP.IPAddress'] = $sqlIp }

            # Active Monitor: Cloud SQL state
            $sqlSelfLink = $sql.selfLink
            if (-not $sqlSelfLink) {
                $sqlSelfLink = "${sqlApi}/projects/${project}/instances/${sqlName}"
            }
            $sqlCompare = "[{`"JsonPathQuery`":`"['state']`",`"AttributeType`":1,`"ComparisonType`":3,`"CompareValue`":`"RUNNABLE`"}]"
            $items += New-DiscoveredItem `
                -Name "GCP Cloud SQL Health - $sqlName" `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams @{
                    RestApiUrl                    = $sqlSelfLink
                    RestApiMethod                 = 'GET'
                    RestApiTimeoutMs              = 15000
                    RestApiUseAnonymous           = '0'
                    RestApiComparisonList         = $sqlCompare
                    RestApiDownIfResponseCodeIsIn = '[401,403,404,500,502,503]'
                } `
                -UniqueKey "GCP:${project}:sql:${sqlName}:active:health" `
                -Attributes $sqlAttrs `
                -Tags @('gcp', 'cloudsql', $sqlName, $sqlRegion)
        }

        # --- Load Balancer forwarding rules ---
        Write-Host "  Querying forwarding rules..." -ForegroundColor DarkGray
        $fwdRules = @()
        try {
            foreach ($fwdResp in @(Get-GCPRESTPages -Aggregated -ExpectedKind 'compute#forwardingRuleAggregatedList' -Uri "${computeApi}/projects/${projectPath}/aggregated/forwardingRules")) {
                if ($fwdResp.items) {
                    foreach ($region in $fwdResp.items.PSObject.Properties) {
                        if ($region.Value.forwardingRules) {
                            $fwdRules += @($region.Value.forwardingRules)
                        }
                    }
                }
            }
        }
        catch {
            if ($strict) { throw "GCP: Could not list all forwarding rules: $_" }
            Write-Verbose "GCP: Could not list forwarding rules: $_"
        }

        Write-Host "  Found $($fwdRules.Count) forwarding rules" -ForegroundColor DarkGray

        foreach ($fwd in $fwdRules) {
            $fwdName = $fwd.name
            $fwdIp   = if ($fwd.IPAddress) { $fwd.IPAddress } else { $null }
            $fwdPort = if ($fwd.portRange) { $fwd.portRange } elseif ($fwd.ports) { ($fwd.ports -join ',') } else { '' }
            $fwdProto = if ($fwd.IPProtocol) { $fwd.IPProtocol } else { '' }
            $fwdRegion = if ($fwd.region) { ($fwd.region -split '/')[-1] } else { 'global' }

            $fwdAttrs = @{
                'DiscoveryHelper.GCP' = 'true'
                'GCP.Project'         = $project
                'GCP.FwdRuleName'     = $fwdName
                'GCP.FwdProtocol'     = $fwdProto
                'GCP.FwdPorts'        = $fwdPort
                'GCP.FwdRegion'       = $fwdRegion
                'GCP.DeviceType'      = 'ForwardingRule'
                'Vendor'              = 'Google Cloud'
            }
            if ($fwdIp) { $fwdAttrs['GCP.IPAddress'] = $fwdIp }

            # Active Monitor: Forwarding rule exists
            $fwdSelfLink = $fwd.selfLink
            $items += New-DiscoveredItem `
                -Name "GCP LB Health - $fwdName" `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams @{
                    RestApiUrl                    = $fwdSelfLink
                    RestApiMethod                 = 'GET'
                    RestApiTimeoutMs              = 15000
                    RestApiUseAnonymous           = '0'
                    RestApiDownIfResponseCodeIsIn = '[401,403,404,500,502,503]'
                } `
                -UniqueKey "GCP:${project}:fwd:${fwdRegion}:${fwdName}:active:health" `
                -Attributes $fwdAttrs `
                -Tags @('gcp', 'loadbalancer', $fwdName, $fwdRegion)
        }

        return $items
    }

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCWiHBbu/Jc5IYB
# ReEs1xaKV/ap05tez5PdENdsNR/99KCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCA5
# AKN/cxyQ6N9AHCOPNIsxyuKCpCnbK6Sr1wEsbGtUqjANBgkqhkiG9w0BAQEFAASC
# AgCGl1t4cPXHiN9Dgd8cTCWfTG8XBpxXOfXD0HhKdbt8fVS/N7pb2lkJW3K3z8jc
# 4ldgcs30DLgup+YBm4iZOZC9AUdXumoEEXQZW2BOY6ovLasxMVAEoys+3w2am8ZS
# 476W+n8+aVxW2ZDKajdnIFuHZ1Avlpaa89jrGgea5ivRtmj0WFVcgZQqr7mKZpT5
# dXjeq0ZDWzmzao4843qfQrxzWe0e9XWkOJUJ7Ym3Ixz7x+lLqvOowt0cjF3v9hKz
# F55kBh1KneMspVWbdSPQ8FUuQBEEPonfeegxo7ILEY3qb+RKiMvAVuMaASUeKOUC
# 8WJr/Ma2xbUZIAv5uwEAtSR7m8lM4xhji1XZMrbl/XRWqzhvmtZIQfjU+Cbu1+aG
# 5h7xSCsKsJeOErd39lfS1txHKBr5wIEj96d1NJcArRuBA+aEdPi5MGTxQIuD7U0z
# cIyXyerb5NTJl8wDcPYtNoHjqqXo6BneTWwTmnrQuvV9aYo3NyPFJ4MC5xlbMsu0
# Okk+qC84WN0hmqetr4dO9nHE/TXO6buW+jCZNBaYngBT4Nam09RPAXfB9AZdg6uL
# u94+c/VD9PcJ1+PhyOmoVVA9qGSgL55BlQL4CS4oDXMb8paaxatWhcey54NT0TOq
# vlf2dqWsU6vqUdB37FA/tzS99HlMrXBNXp0/73QzR4K0k6GCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDExODM2MDdaMC8GCSqGSIb3DQEJBDEiBCDSbasjeiQI
# l2DjYYt1+xk/8BnzK1niRUFXgDRoOwe2MzANBgkqhkiG9w0BAQEFAASCAgBVCQ4I
# 5W/G4G8qoCtsRVNzDNfM9R4N0ToByQ4zuBuO0C8jnW5C6sTsZDmqjQ4NCAor0VN+
# oSislxIJYvRlKr3mkG8CdrqTHd7LOULpmUExqnhDseni3nzVraZhfpFV+L7AuNGW
# YXUBb1DmLPWBGlhmOb9g2vB8zAEEDu4A4eVbjVfzTdDBFJiA1+0pH+jm31UGYcbE
# JGgdTc3shuHHQaA5Yi8gAliBqXdF9dl36oSiM2mnbm5jsZ8WClm/B0MnfBilzAyp
# kan1e7t0ap1TG8XPT4ziGPAoOO99UjLiinIUzN/PbkOCtmuWeQ5szGyKYTa2j9Us
# CTcqcCpEY7Mf0lbxQvFXQ6M4HbLoFKs7PcEBlJWCqk01V30PtEu4Q2nLq/M1jMdw
# lZCSOJKnq2lBowih3go9WNR/U6TzpJLVLnWLUlVwYpOYx24XJfBlZFtdy7YLvlKT
# PxccVIA0SljHwH5ax9Lpbi+x0M4KxHSJyJU7W8dtw3nTya1fX7PA2WXhal5XvsQN
# UOtT6qyeSSOn1f2/YpBv8RnyssY098XJp82ebiHQhN9MdBnxg72rsS0SRJFKmHtd
# /3SP7y7tu8lkcbLWetumlLyZeKuhGs9VDUGof0paS9avHuj+VOTV2aNDCvG+DAr+
# 4GsrnxizX6okpYLwqKNRJzh3kLwhM3lqCDHNXg==
# SIG # End signature block
