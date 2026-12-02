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

function Test-AzureUnsupportedMetricNamespace {
    param(
        [System.Management.Automation.ErrorRecord]$ErrorRecord,
        [string]$ResourceType
    )

    if (-not $ResourceType -or -not $ErrorRecord.Exception.Response -or
        [int]$ErrorRecord.Exception.Response.StatusCode -ne 400 -or
        -not $ErrorRecord.ErrorDetails.Message) {
        return $false
    }
    try { $body = ConvertFrom-Json -InputObject $ErrorRecord.ErrorDetails.Message -ErrorAction Stop }
    catch { return $false }
    $prefix = [regex]::Escape($ResourceType)
    return ($body.code -ceq 'BadRequest' -and
        $body.message -match "^${prefix} is not a supported platform metric namespace, supported ones are ")
}

function Get-AzureWUGDevicePlan {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][PSCustomObject[]]$Plan,
        [Parameter(Mandatory = $true)][string[]]$SubscriptionId
    )

    $subscriptions = @{}
    foreach ($subscription in $SubscriptionId) {
        if ($subscription -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or
            $subscriptions.ContainsKey($subscription)) {
            throw 'Azure WUG planning requires unique subscription IDs.'
        }
        $subscriptions[$subscription] = $true
    }
    $devices = [ordered]@{}
    $monitorKeys = @{}
    $sha = [Security.Cryptography.SHA256]::Create()
    try {
        foreach ($item in $Plan) {
            $attrs = $item.Attributes
            if ($item.ProviderName -ne 'Azure' -or $attrs -isnot [System.Collections.IDictionary] -or
                $item.MonitorType -ne 'RestApi' -or $item.ItemType -notin @('ActiveMonitor', 'PerformanceMonitor') -or
                $item.MonitorParams -isnot [hashtable] -or [string]::IsNullOrWhiteSpace([string]$item.UniqueKey)) {
                throw 'The Azure WUG plan contains an unsupported monitor.'
            }
            if ($attrs.Contains('DiscoveryHelper.Azure.Identity')) {
                throw 'The Azure WUG plan cannot supply its own ownership marker.'
            }
            $subscription = [string]$attrs['Azure Subscription ID']
            if (-not $subscriptions.ContainsKey($subscription)) { throw 'The Azure WUG plan contains an out-of-scope subscription.' }
            $resourceId = [string]$attrs['SYS:AzureResourceID']
            $budget = [string]$attrs['Azure Budget Name']
            if ($resourceId) {
                $prefix = '^/subscriptions/' + [regex]::Escape($subscription) + '/resourceGroups/[^/]+/providers/[^/]+/[^/]+/[^/]+(?:/[^/]+)*$'
                if ($resourceId -notmatch $prefix -or $budget) { throw 'The Azure WUG plan has an invalid resource identity.' }
                $type = 'Resource'
            }
            else {
                if ($budget -notmatch '^[A-Za-z0-9._-]+$') { throw 'The Azure WUG plan has an invalid budget identity.' }
                $resourceId = "/subscriptions/$subscription/providers/Microsoft.Consumption/budgets/$budget"
                $type = 'Budget'
            }
            $params = $item.MonitorParams
            $uri = $null
            if (-not [uri]::TryCreate([string]$params.RestApiUrl, [UriKind]::Absolute, [ref]$uri) -or
                $uri.Scheme -ne 'https' -or $uri.Host -ine 'management.azure.com' -or $uri.Port -ne 443 -or
                $uri.UserInfo -or $uri.Fragment -or $params.RestApiCustomHeader) {
                throw "Azure monitor '$($item.Name)' has an invalid endpoint."
            }
            $path = [uri]::UnescapeDataString($uri.AbsolutePath)
            if ($item.ItemType -eq 'ActiveMonitor') {
                if ($type -ne 'Resource' -or $params.RestApiMethod -cne 'GET' -or
                    [string]$params.RestApiUseAnonymous -ne '0' -or
                    ($path -ine $resourceId -and $path -ine "$resourceId/providers/Microsoft.ResourceHealth/availabilityStatuses/current")) {
                    throw "Azure monitor '$($item.Name)' has an invalid active-monitor definition."
                }
                try { $null = ConvertFrom-Json -InputObject $params.RestApiComparisonList -ErrorAction Stop }
                catch { throw "Azure monitor '$($item.Name)' has an invalid comparison." }
                $monitorParams = @{
                    RestApiUrl = $uri.AbsoluteUri; RestApiMethod = 'GET'
                    RestApiTimeoutMs = $params.RestApiTimeoutMs; RestApiUseAnonymous = '0'
                    RestApiComparisonList = $params.RestApiComparisonList
                    RestApiDownIfResponseCodeIsIn = $params.RestApiDownIfResponseCodeIsIn
                }
            }
            else {
                $expectedPath = if ($type -eq 'Budget') { $resourceId } else { "$resourceId/providers/Microsoft.Insights/metrics" }
                if ($params.RestApiHttpMethod -cne 'GET' -or [string]$params.RestApiUseAnonymousAccess -ne '0' -or
                    $path -ine $expectedPath -or [string]::IsNullOrWhiteSpace([string]$params.RestApiJsonPath)) {
                    throw "Azure monitor '$($item.Name)' has an invalid performance-monitor definition."
                }
                $monitorParams = @{
                    RestApiUrl = $uri.AbsoluteUri; RestApiJsonPath = $params.RestApiJsonPath
                    RestApiHttpMethod = 'GET'; RestApiHttpTimeoutMs = $params.RestApiHttpTimeoutMs
                    RestApiUseAnonymousAccess = '0'
                }
            }
            $address = [string]$attrs['Azure.IPAddress']
            if (-not $address) { $address = '0.0.0.0' }
            $parsedAddress = $null
            if (-not [Net.IPAddress]::TryParse($address, [ref]$parsedAddress) -or
                $parsedAddress.AddressFamily -ne [Net.Sockets.AddressFamily]::InterNetwork) {
                throw "Azure resource '$resourceId' requires an IPv4 address."
            }
            $identity = "Azure:$($resourceId.ToLowerInvariant())"
            $deviceHash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($identity))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
            $monitorKey = "$identity`n$($item.ItemType)`n$($item.UniqueKey)"
            if ($monitorKeys.ContainsKey($monitorKey)) { throw "Azure resource '$resourceId' has a duplicate monitor identity." }
            $monitorKeys[$monitorKey] = $true
            $monitorHash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($monitorKey.ToLowerInvariant()))).TrimEnd('=').Replace('+', '-').Replace('/', '_')
            if (-not $devices.Contains($identity)) {
                $devices[$identity] = [pscustomobject]@{
                    Identity = $identity; DeviceType = $type; Address = $address
                    WUGName = "Azure $type [$deviceHash]"; OwnershipMarker = "WUGDiscovery.Azure/v1/$deviceHash"
                    Items = [System.Collections.Generic.List[object]]::new()
                }
            }
            elseif ($devices[$identity].Address -ine $address) { throw "Azure resource '$resourceId' has conflicting addresses." }
            $monitor = $item.PSObject.Copy()
            $monitor.Name = "Azure $($item.ItemType) [$monitorHash]"
            $monitor.MonitorParams = $monitorParams
            $devices[$identity].Items.Add($monitor)
        }
    }
    finally { $sha.Dispose() }
    foreach ($device in $devices.Values) {
        $active = @($device.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' }).Count
        if (($device.DeviceType -eq 'Resource' -and $active -ne 1) -or
            ($device.DeviceType -eq 'Budget' -and $active -ne 0)) {
            throw "Azure resource '$($device.Identity)' has an incomplete health-monitor plan."
        }
    }
    return @($devices.Values)
}

function Assert-AzureWUGMonitorResponses {
    param([Parameter(Mandatory = $true)][object[]]$Plan)

    $responses = @{}
    foreach ($item in $Plan) {
        $isBudget = $item.ItemType -eq 'PerformanceMonitor' -and $item.Attributes['Azure Budget Name']
        if ($item.ItemType -ne 'ActiveMonitor' -and -not $isBudget) { continue }
        $uri = $null
        if (-not [uri]::TryCreate([string]$item.MonitorParams.RestApiUrl, [UriKind]::Absolute, [ref]$uri) -or
            $uri.Scheme -ne 'https' -or $uri.Host -ine 'management.azure.com' -or
            $uri.Port -ne 443 -or $uri.UserInfo -or $uri.Fragment) {
            throw "Azure monitor '$($item.Name)' has an invalid validation endpoint."
        }
        if (-not $responses.ContainsKey($uri.AbsoluteUri)) {
            try { $responses[$uri.AbsoluteUri] = Invoke-AzureREST -Uri $uri.AbsoluteUri -Method GET }
            catch { throw "Azure monitor '$($item.Name)' could not be validated: $($_.Exception.Message)" }
        }
        $paths = if ($isBudget) {
            @([string]$item.MonitorParams.RestApiJsonPath -replace '^\$', '')
        }
        else {
            try {
                $comparisons = ConvertFrom-Json -InputObject $item.MonitorParams.RestApiComparisonList -ErrorAction Stop
                @($comparisons | ForEach-Object { [string]$_.JsonPathQuery })
            }
            catch { throw "Azure monitor '$($item.Name)' has an invalid comparison." }
        }
        if (-not $paths.Count) { throw "Azure monitor '$($item.Name)' has no validation path." }
        foreach ($path in $paths) {
            $matches = if ($isBudget) {
                [regex]::Matches($path, '\.([A-Za-z0-9_-]+)')
            }
            else {
                [regex]::Matches($path, "\['([A-Za-z0-9_-]+)'\]")
            }
            if (-not $matches.Count -or (($matches | ForEach-Object { $_.Value }) -join '') -cne $path) {
                throw "Azure monitor '$($item.Name)' has an unsupported validation path."
            }
            $value = $responses[$uri.AbsoluteUri]
            foreach ($match in $matches) {
                $key = $match.Groups[1].Value
                if ($value -is [System.Collections.IDictionary]) {
                    if (-not $value.Contains($key)) { throw "Azure monitor '$($item.Name)' returned a missing field." }
                    $value = $value[$key]
                }
                else {
                    if ($null -eq $value -or -not $value.PSObject.Properties[$key]) {
                        throw "Azure monitor '$($item.Name)' returned a missing field."
                    }
                    $value = $value.PSObject.Properties[$key].Value
                }
            }
            if ($null -eq $value) { throw "Azure monitor '$($item.Name)' returned a null field." }
            if ($isBudget) {
                $number = 0.0
                if (-not [double]::TryParse([string]$value, [Globalization.NumberStyles]::Float,
                    [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -or
                    [double]::IsNaN($number) -or [double]::IsInfinity($number)) {
                    throw "Azure monitor '$($item.Name)' returned a non-numeric budget value."
                }
            }
        }
    }
}

function Get-AzureWUGPreflight {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][PSCustomObject[]]$Plan,
        [Parameter(Mandatory = $true)][string[]]$SubscriptionId,
        [Parameter(Mandatory = $true)][string]$TenantId,
        [Parameter(Mandatory = $true)][string]$ApplicationId,
        [Parameter(Mandatory = $true)][ValidateRange(1, 2147483647)][int]$WUGRestCredentialId,
        [switch]$ConfirmSubscriptionVisibility
    )

    $guidPattern = '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
    if (-not $ConfirmSubscriptionVisibility -or $TenantId -notmatch $guidPattern -or $ApplicationId -notmatch $guidPattern) {
        throw 'Azure WUG preflight requires valid tenant and application IDs and an explicit subscription visibility confirmation.'
    }
    if (-not $global:WhatsUpServerBaseURI -or -not (Get-Command -Name Get-WUGAPIResponse -ErrorAction SilentlyContinue)) {
        throw 'A WUG connection and Get-WUGAPIResponse are required.'
    }
    $devices = @(Get-AzureWUGDevicePlan -Plan $Plan -SubscriptionId $SubscriptionId)
    if (-not $devices.Count) { throw 'The Azure WUG plan is empty.' }

    $credential = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/credentials/$WUGRestCredentialId`?view=details" -Method GET -MaxRetries 0 -ErrorAction Stop
    if (-not $credential -or $credential.success -eq $false -or @($credential.errors | Where-Object { $_ }).Count -or
        [string]$credential.data.id -ne [string]$WUGRestCredentialId -or $credential.data.type -ne 'rest api') {
        throw "WUG credential $WUGRestCredentialId is not a verified REST credential."
    }
    $expectedBags = @{
        'CredRestAPI:Authtype' = '1'
        'CredRestAPI:GrantType' = '0'
        'CredRestAPI:TokenUrl' = "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token"
        'CredRestAPI:ClientId' = $ApplicationId
        'CredRestAPI:Scope' = 'https://management.azure.com/.default'
    }
    foreach ($name in $expectedBags.Keys) {
        $bags = @($credential.data.propertyBags | Where-Object { $_.name -ceq $name })
        if ($bags.Count -ne 1 -or [string]$bags[0].value -ine $expectedBags[$name]) {
            throw "WUG credential $WUGRestCredentialId has a missing or incompatible $name property."
        }
    }
    $tlsBags = @($credential.data.propertyBags | Where-Object { $_.name -ceq 'CredRestAPI:IgnoreCertificateErrorsForOAuth2Token' })
    if ($tlsBags.Count -ne 1 -or [string]$tlsBags[0].value -notin @('0', 'false')) {
        throw "WUG credential $WUGRestCredentialId has a missing or incompatible OAuth TLS verification property."
    }
    $matches = @(Get-WUGDiscoveryOwnedDeviceMatches -DevicePlan $devices `
        -AttributeName 'DiscoveryHelper.Azure.Identity' -MarkerPrefix 'WUGDiscovery.Azure/v1/')
    $byIdentity = @{}
    foreach ($match in $matches) {
        if (-not $match -or [string]::IsNullOrWhiteSpace([string]$match.Identity) -or $byIdentity.ContainsKey([string]$match.Identity)) {
            throw 'WUG returned a duplicate or invalid device match.'
        }
        $byIdentity[$match.Identity] = $match
    }
    if ($matches.Count -ne $devices.Count) { throw 'WUG returned an incomplete device match list.' }
    $libraries = @{
        ActiveMonitor = Get-WUGMonitorLibraryMap -Type active -AsObject -RejectDuplicateNames
        PerformanceMonitor = Get-WUGMonitorLibraryMap -Type performance -AsObject -RejectDuplicateNames
    }
    $matchedAssignments = @{}
    foreach ($device in $devices) {
        $matchedAssignments[$device.Identity] = @{}
        $match = $byIdentity[$device.Identity]
        if (-not $match -or $match.Match -notin @('Existing', 'NotFound')) {
            throw "WUG did not return a valid match for '$($device.Identity)'."
        }
        foreach ($item in $device.Items) {
            $library = $libraries[$item.ItemType]
            if ($library.ContainsKey($item.Name)) {
                $monitor = $library[$item.Name]
                $id = 0
                $monitorId = if ($monitor.id) { $monitor.id } else { $monitor.monitorId }
                if ($monitor.name -cne $item.Name -or -not [int]::TryParse([string]$monitorId, [ref]$id) -or $id -le 0) {
                    throw "WUG monitor '$($item.Name)' has an invalid identity."
                }
                Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $monitor
            }
        }
        if ($match.Match -ne 'Existing') { continue }
        $deviceId = 0
        if (-not [int]::TryParse([string]$match.DeviceId, [ref]$deviceId) -or $deviceId -le 0) {
            throw "WUG returned an invalid device ID for '$($device.Identity)'."
        }
        $assignedCredential = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/credentials/-?type=restapi&view=basic" -Method GET -MaxRetries 0 -ErrorAction Stop
        if (-not $assignedCredential -or $assignedCredential.success -eq $false -or
            @($assignedCredential.errors | Where-Object { $_ }).Count -or $assignedCredential.data -isnot [array] -or
            @($assignedCredential.data).Count -ne 1 -or [string]$assignedCredential.data[0].id -ne [string]$WUGRestCredentialId) {
            throw "WUG device $deviceId does not have the selected REST credential."
        }
        foreach ($type in @('active', 'performance')) {
            $assignments = [System.Collections.Generic.List[object]]::new()
            $pageId = $null; $seen = @{}; $assignmentIds = @{}
            do {
                $uri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/monitors/-?view=status&type=$type&enabledOnly=false&limit=250"
                if ($pageId) { $uri += '&pageId=' + [uri]::EscapeDataString($pageId) }
                $response = Get-WUGAPIResponse -Uri $uri -Method GET -MaxRetries 0 -ErrorAction Stop
                if (-not $response -or $response.success -eq $false -or @($response.errors | Where-Object { $_ }).Count -or
                    $response.data -isnot [array] -or -not $response.paging -or
                    -not $response.paging.PSObject.Properties['size'] -or $response.paging.size -ne @($response.data).Count) {
                    throw "WUG returned an incomplete $type assignment page for device $deviceId."
                }
                foreach ($entry in $response.data) {
                    $id = 0; $monitorId = 0
                    if (-not $entry -or -not [int]::TryParse([string]$entry.id, [ref]$id) -or $id -le 0 -or
                        -not [int]::TryParse([string]$entry.monitorTypeId, [ref]$monitorId) -or $monitorId -le 0 -or
                        $assignmentIds.ContainsKey([string]$id)) {
                        throw "WUG returned an invalid assignment for device $deviceId."
                    }
                    $assignmentIds[[string]$id] = $true
                    $assignments.Add($entry)
                }
                $pageId = [string]$response.paging.nextPageId
                if ($pageId) {
                    if ($seen.ContainsKey($pageId) -or $seen.Count -ge 100) { throw "WUG assignment pagination repeated for device $deviceId." }
                    $seen[$pageId] = $true
                }
            } while ($pageId)
            $itemType = if ($type -eq 'active') { 'ActiveMonitor' } else { 'PerformanceMonitor' }
            foreach ($item in @($device.Items | Where-Object { $_.ItemType -eq $itemType })) {
                $library = $libraries[$itemType]
                $known = if ($library.ContainsKey($item.Name)) { $library[$item.Name] } else { $null }
                $monitorId = if ($known.id) { $known.id } else { $known.monitorId }
                $assigned = @($assignments | Where-Object {
                    $_.monitorTypeName -ieq $item.Name -or ($monitorId -and [string]$_.monitorTypeId -eq [string]$monitorId)
                })
                if ($assigned.Count -gt 1 -or ($assigned.Count -eq 1 -and
                    (-not $known -or [string]$assigned[0].monitorTypeId -ne [string]$monitorId -or
                        $assigned[0].monitorTypeName -cne $item.Name -or $assigned[0].type -ne $type -or
                        $assigned[0].enabled -ne $true -or $assigned[0].isGlobal -ne $true -or
                        ($type -eq 'active' -and $assigned[0].active.comment -cne $device.OwnershipMarker)))) {
                    throw "WUG has an ambiguous or conflicting assignment for '$($item.Name)'."
                }
                if ($assigned.Count -eq 1) { $matchedAssignments[$device.Identity][$item.Name] = $assigned[0] }
            }
        }
    }
    return [pscustomobject]@{ Devices = $devices; Matches = $matches; Libraries = $libraries; Assignments = $matchedAssignments }
}

function Invoke-AzureWUGProvision {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)][PSCustomObject[]]$Plan,
        [Parameter(Mandatory = $true)][string[]]$SubscriptionId,
        [Parameter(Mandatory = $true)][string]$TenantId,
        [Parameter(Mandatory = $true)][string]$ApplicationId,
        [Parameter(Mandatory = $true)][ValidateRange(1, 2147483647)][int]$WUGRestCredentialId,
        [switch]$ConfirmSubscriptionVisibility
    )

    $argsForPreflight = @{
        Plan = $Plan; SubscriptionId = $SubscriptionId; TenantId = $TenantId; ApplicationId = $ApplicationId
        WUGRestCredentialId = $WUGRestCredentialId; ConfirmSubscriptionVisibility = $ConfirmSubscriptionVisibility
    }
    $state = Get-AzureWUGPreflight @argsForPreflight
    if (-not $PSCmdlet.ShouldProcess('Azure plan', 'Create or reuse WUG devices and REST monitors')) {
        return [pscustomobject]@{ Planned = $true; DevicesCreated = 0; MonitorsCreated = 0; AssignmentsCreated = 0 }
    }

    $createdDevices = 0; $createdMonitors = 0; $createdAssignments = 0
    try {
        foreach ($device in $state.Devices) {
            foreach ($item in $device.Items) {
                if ($state.Libraries[$item.ItemType].ContainsKey($item.Name)) { continue }
                $params = @{ Type = 'RestApi'; Name = $item.Name; Confirm = $false; ErrorAction = 'Stop' }
                foreach ($name in $item.MonitorParams.Keys) { $params[$name] = $item.MonitorParams[$name] }
                if ($item.ItemType -eq 'ActiveMonitor') {
                    $created = Add-WUGActiveMonitor @params
                    $id = $created
                }
                else {
                    $created = Add-WUGPerformanceMonitor @params
                    $id = if ($created.Success -eq $true) { $created.MonitorId } else { $null }
                }
                $parsedId = 0
                if (-not [int]::TryParse([string]$id, [ref]$parsedId) -or $parsedId -le 0) {
                    throw "WUG did not confirm creation of monitor '$($item.Name)'."
                }
                $createdMonitors++
            }
        }
        $state = Get-AzureWUGPreflight @argsForPreflight
        foreach ($device in $state.Devices) {
            foreach ($item in $device.Items) {
                if (-not $state.Libraries[$item.ItemType].ContainsKey($item.Name)) {
                    throw "WUG monitor '$($item.Name)' is missing after creation."
                }
            }
        }
        foreach ($device in $state.Devices) {
            $match = @($state.Matches | Where-Object { $_.Identity -eq $device.Identity })
            if ($match.Count -ne 1) { throw "WUG returned an ambiguous device match for '$($device.Identity)'." }
            if ($match[0].Match -eq 'Existing') { continue }
            $recheck = @(Get-WUGDiscoveryOwnedDeviceMatches -DevicePlan @($device) `
                -AttributeName 'DiscoveryHelper.Azure.Identity' -MarkerPrefix 'WUGDiscovery.Azure/v1/')
            if ($recheck.Count -ne 1 -or $recheck[0].Match -ne 'NotFound') {
                throw "WUG device '$($device.WUGName)' appeared or could not be rechecked."
            }
            $attrs = @(@{ name = 'DiscoveryHelper.Azure.Identity'; value = $device.OwnershipMarker })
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
                -AttributeName 'DiscoveryHelper.Azure.Identity' -MarkerPrefix 'WUGDiscovery.Azure/v1/')
            if ($verified.Count -ne 1 -or $verified[0].Match -ne 'Existing' -or
                @($created.idMap | Where-Object { [string]$_.resultId -eq [string]$verified[0].DeviceId }).Count -ne 1) {
                throw "WUG could not verify new device '$($device.WUGName)'."
            }
            $createdDevices++
            $deviceId = [int]$verified[0].DeviceId
            $body = ConvertTo-Json -InputObject ([string]$WUGRestCredentialId) -Compress
            $assigned = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/credentials/-" `
                -Method PUT -Body $body -MaxRetries 0 -ErrorAction Stop
            if (-not $assigned -or $assigned.success -eq $false -or
                @($assigned.errors | Where-Object { $_ }).Count -or @($assigned.data.errors | Where-Object { $_ }).Count -or
                $assigned.data.success -eq $false -or ($null -ne $assigned.data.successful -and $assigned.data.successful -ne 1)) {
                throw "WUG did not confirm credential assignment for device $deviceId."
            }
        }
        $state = Get-AzureWUGPreflight @argsForPreflight
        foreach ($device in $state.Devices) {
            $match = @($state.Matches | Where-Object { $_.Identity -eq $device.Identity })
            if ($match.Count -ne 1 -or $match[0].Match -ne 'Existing') {
                throw "WUG device '$($device.WUGName)' is missing after creation."
            }
            $deviceId = [int]$match[0].DeviceId
            foreach ($item in $device.Items) {
                if ($state.Assignments[$device.Identity].ContainsKey($item.Name)) { continue }
                $monitor = $state.Libraries[$item.ItemType][$item.Name]
                if (-not $monitor) { throw "WUG monitor '$($item.Name)' is missing." }
                $monitorId = if ($monitor.id) { $monitor.id } else { $monitor.monitorId }
                $type = if ($item.ItemType -eq 'ActiveMonitor') { 'active' } else { 'performance' }
                $body = @{ type = $type; monitorTypeId = [string]$monitorId; isGlobal = $true; enabled = $true }
                if ($type -eq 'active') { $body.active = @{ comment = $device.OwnershipMarker; pollingIntervalSeconds = 300 } }
                else { $body.performance = @{ pollingIntervalMinutes = 60 } }
                $result = Get-WUGAPIResponse -Uri "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/monitors/-" `
                    -Method POST -Body (ConvertTo-Json -InputObject $body -Depth 6 -Compress) -MaxRetries 0 -ErrorAction Stop
                if (-not $result -or $result.success -eq $false -or @($result.errors | Where-Object { $_ }).Count -or
                    @($result.data.errors | Where-Object { $_ }).Count -or $result.data.successful -ne 1) {
                    throw "WUG did not confirm assignment of '$($item.Name)' to device $deviceId."
                }
                $createdAssignments++
            }
        }
        $state = Get-AzureWUGPreflight @argsForPreflight
        foreach ($device in $state.Devices) {
            foreach ($item in $device.Items) {
                if (-not $state.Assignments[$device.Identity].ContainsKey($item.Name)) {
                    throw "WUG did not persist assignment of '$($item.Name)'."
                }
            }
        }
    }
    catch {
        throw "Azure provisioning stopped after $createdDevices verified devices, $createdMonitors confirmed monitors, and $createdAssignments confirmed assignments; WUG may be partially changed. $($_.Exception.Message)"
    }
    return [pscustomobject]@{ Planned = $false; DevicesCreated = $createdDevices; MonitorsCreated = $createdMonitors; AssignmentsCreated = $createdAssignments }
}

Register-DiscoveryProvider -Name 'Azure' `
    -MatchAttribute 'DiscoveryHelper.Azure' `
    -AuthType 'BearerToken' `
    -DefaultPort 443 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $false `
    -DiscoverScript {
        param($ctx)

        $items = @()
        $strictPush = [bool]($ctx.Options -and $ctx.Options.RequireCompletePush)
        $strict = [bool]($ctx.Options -and ($ctx.Options.RequireCompletePush -or $ctx.Options.RequireCompleteInventory))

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
        function Assert-AzureResourceInventory {
            param([object[]]$Resources, [string]$SubscriptionId, [string]$ResourceGroup, [hashtable]$Seen)
            $prefix = '^/subscriptions/' + [regex]::Escape($SubscriptionId) + '/resourceGroups/'
            foreach ($resource in $Resources) {
                $id = [string]$resource.ResourceId
                if (-not $resource -or $id -notmatch ($prefix + '([^/]+)/providers/[^/]+/[^/]+/[^/]+(?:/.*)?$') -or
                    [string]::IsNullOrWhiteSpace([string]$resource.ResourceName) -or
                    [string]::IsNullOrWhiteSpace([string]$resource.ResourceType) -or
                    ($ResourceGroup -and $Matches[1] -ine $ResourceGroup)) {
                    throw "Azure: Resource inventory contains an invalid or out-of-scope resource for subscription '$SubscriptionId'."
                }
                if ($Seen.ContainsKey($id)) { throw "Azure: Resource inventory contains a duplicate resource ID '$id'." }
                $Seen[$id] = $true
            }
        }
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
                if ($strictPush -and @($targetSubs | Where-Object { $_ -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' }).Count -gt 0) {
                    throw 'Azure: Strict discovery requires explicit subscription IDs; tenant-wide or name-based scope is not provably complete.'
                }
                if ($targetSubs.Count -gt 0 -and $targetSubs[0] -ne $tenantId) {
                    $subscriptions = $subscriptions | Where-Object {
                        $_.SubscriptionId -in $targetSubs -or $_.SubscriptionName -in $targetSubs
                    }
                    if ($strict) {
                        foreach ($targetSub in $targetSubs) {
                            $matchingSubs = @($subscriptions | Where-Object { $_.SubscriptionId -eq $targetSub -or $_.SubscriptionName -eq $targetSub })
                            if ($matchingSubs.Count -ne 1) {
                                throw "Azure: Requested subscription '$targetSub' was not returned uniquely as enabled and accessible."
                            }
                        }
                    }
                }
            }
            elseif ($strictPush) {
                throw 'Azure: Strict discovery requires explicit subscription IDs; tenant-wide scope cannot prove complete resource visibility.'
            }
            Write-Host "  Subscriptions: $(@($subscriptions).Count)" -ForegroundColor DarkGray

            foreach ($sub in $subscriptions) {
                Write-Host "    Subscription: $($sub.SubscriptionName)" -ForegroundColor DarkGray
                $seenResourceIds = @{}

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
                    if ($strict) { throw "Azure: Subscription-level resource inventory is incomplete for $($sub.SubscriptionId): $_" }
                    Write-Warning "Subscription-level pre-fetch failed, falling back to per-RG: $_"
                    $subResourceCache = $null
                }

                if ($strict -and $null -ne $subResourceCache) {
                    Assert-AzureResourceInventory -Resources $subResourceCache -SubscriptionId $sub.SubscriptionId -Seen $seenResourceIds
                }
                if ($null -ne $subResourceCache) {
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
                    if ($null -ne $subResourceCache) {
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
                        if ($strict) {
                            Assert-AzureResourceInventory -Resources @($resources) -SubscriptionId $sub.SubscriptionId `
                                -ResourceGroup $rg.ResourceGroupName -Seen $seenResourceIds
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
                    if ($strictPush -and -not (Test-AzureUnsupportedMetricNamespace -ErrorRecord $_ -ResourceType $res.FullType)) {
                        throw "Azure: Metric enumeration failed for ${resId}: $($_.Exception.Message)"
                    }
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
                        if ($strictPush) { throw "Azure: Metric validation failed for ${resId}: $($_.Exception.Message)" }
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
                            if ($strictPush) { throw "Azure: Metric poll probe failed for ${resId}: $($_.Exception.Message)" }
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
                    if ($strictPush) { throw "Azure: Budget enumeration failed for ${subId}: $($_.Exception.Message)" }
                    Write-Verbose "Could not query budgets for subscription ${subName}: $_"
                    continue
                }

                $budgetNames = @{}
                foreach ($budget in $budgets) {
                    $budgetName = $budget.name
                    if ($strictPush -and ([string]::IsNullOrWhiteSpace([string]$budgetName) -or $budgetNames.ContainsKey([string]$budgetName))) {
                        throw "Azure: Budget enumeration returned an invalid or duplicate name for subscription $subId."
                    }
                    if (-not $budgetName) { continue }
                    $budgetNames[[string]$budgetName] = $true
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

        if ($strictPush -and $items.Count) { Assert-AzureWUGMonitorResponses -Plan $items }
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
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBajYrJimJW0ezx
# bUwmlO7YrARUOeP05JnGfiWUCC/2baCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDh
# QfblyUspmBW+RZhitcVPkEJjHAez+KoLENkJ9RJFbjANBgkqhkiG9w0BAQEFAASC
# AgDlszlaaTkw1UHpM/SVGm+tMJEgk2JVBmFfWL12NbS0zG3RvVdZVSJ3lFggTwNS
# jZRQKHFvO8D751Q29ynov2lDtfwq0rMHIfK7C7+bnEy58aE0FYnTyUFZNBE47aWL
# 3l1PKryqsrbEB0qQAwxp5Xxudv9jNgUybEfzcjPFYouQ0pl2t0At+Pv2dxcY776W
# jNMPY6icPrtIfLPoCKmVb1XKdcgAq7cKuDiuhhj8rCt3QvpllH3Y0N4HxYeVqVoX
# 0CgVUfky2KCYpMsy4b2/97dkwmvoj34Ab93C5FXqHeKO6T0TepKjKJWid4Pj75/L
# WovS6aHXMPRLnHeDKblq1kvjWipgPssTzYi3iXyTejobSKVoe4ouie29WGLh3GHY
# vgx+04AwzJTSeDYT/e/QA0jSsuVuNnlIEZhWqapr7fBkvKHWAAmq+FrwthNwkVtM
# KWJPoAXWh/uaASnLfeArLSPAWNOiUHI7ax9v1MegQFlUA5/YizbhOI2oDKQlIcP2
# W0xMZ/EppIJsG5ZOlrrABBZM4F7S1tpSYLmU7HUKtwFyNBhPzarLp4hCc3rOL9bZ
# 68KipPFeghodtnqZDI1eZ0uDeuGHBj8HzYYR5m+uyW70R2pM4N4CShd/e5rx87s7
# I1icNnWw1frwkSeeLpw58pleNPyjj6Ca6udYqacUxR5AWKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDIwMTM0MjNaMC8GCSqGSIb3DQEJBDEiBCBERO01kDPT
# FxwgMOOzwWJAa4Dd+HNFAbaRxC7xa16RzjANBgkqhkiG9w0BAQEFAASCAgCmIEei
# X+I7jY4wcWdtRE8SbWzLrOPCVKl1qcl9gUF+ov86eNdY6lGatszF5SzWvWQiCqsC
# ufKHLEnhMwZqFDbDzjM19TKlBYqNQTeeKBn+OXqGB5e/eXLQ/HU24zTQ8fj2QAjn
# AhYwVvUoWJBh5+tJIfqAPFYmOFF7uuLuywzwYQ382ctTUGDZ7yUy9b7U9zVq19JF
# I9M+/ua7Pbftb7pkBZR5x5A5PGYcKRDXuydCmsiqckabKn88rcg0ZMXBfR6Z4Wp6
# 8zkCmcHwc9+k7JYhl/KSh32FRUjeac/HxGYhh14RBK5hrmbQ8/0kHY8ksY2yplVZ
# Bbi9e3I3h94or+EPIB+8DY1rcycEizX+6US498cFAYzGTcHhasnk6106YwOpM7UI
# cII+lfaXQNuoUFJeda4cPdZxq7PcbfUdTzGH2McZp8RE2HRXHl9IG2MrtYylseTz
# Iyq34mxqm6lZQEjH4caNgj6l0B/PkmOj/lMCf/mjv4ct5oFHe8cbgc8ertGnhycI
# XKewG1PdQ7t9hffKtf5z3AkhvYkQlwO+22v04iggQ2l4ry2G7WhsKY33jzBFFZzG
# eu9idB8mceqsgAI1HFmZEOmrCaltS3VrUmZoDiWE7VDC+8UciZwnG96Ryvt3NbmQ
# fTbSndelFLFtoOJnybKcZoSEM2KFamhgeDte4g==
# SIG # End signature block
