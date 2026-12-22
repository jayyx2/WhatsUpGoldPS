<#
.SYNOPSIS
    Discovers local UniFi Network and optionally Protect inventory and REST monitors.

.DESCRIPTION
    Uses the local UniFi Network Integration API with a read-only API key sent in
    the X-API-KEY header. WUG monitor templates use controller-specific endpoint
    URLs and a static custom header because WUG does not expand credential
    variables in REST custom-header property bags. HTTP 429 responses are
    retried up to three times, honoring Retry-After up to 60 seconds; longer
    server-requested waits stop the request instead of retrying early.
#>

. (Join-Path $PSScriptRoot '..\DiscoveryCertificateValidation.ps1')

function Invoke-UniFiNetworkApi {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Uri,
        [Parameter(Mandatory = $true)][string]$ApiKey,
        [bool]$IgnoreCertificateErrors = $false,
        [string]$PinnedCertificateSha256
    )

    $headers = @{ 'X-API-KEY' = $ApiKey; Accept = 'application/json' }
    $invokeParams = @{ Uri = $Uri; Method = 'GET'; Headers = $headers; TimeoutSec = 30; ErrorAction = 'Stop' }
    $oldCallback = [System.Net.ServicePointManager]::ServerCertificateValidationCallback

    if ($IgnoreCertificateErrors -and $PSVersionTable.PSVersion.Major -ge 6) {
        $invokeParams['SkipCertificateCheck'] = $true
    }
    elseif ($IgnoreCertificateErrors) {
        [System.Net.ServicePointManager]::ServerCertificateValidationCallback =
            Get-DiscoveryIgnoreCertificateCallback
    }

    try {
        for ($attempt = 0; ; $attempt++) {
            try {
                if ($PinnedCertificateSha256) {
                    return Invoke-WUGPinnedHttpRequest -Uri $Uri -Method GET -Headers $headers -CertificatePin $PinnedCertificateSha256
                }
                return Invoke-RestMethod @invokeParams
            }
            catch {
                $response = $null
                $exception = $_.Exception
                while ($exception) {
                    if ($exception.PSObject.Properties['Response'] -and $exception.Response) {
                        $response = $exception.Response
                        break
                    }
                    $exception = $exception.InnerException
                }
                if (-not $response -or [int]$response.StatusCode -ne 429 -or $attempt -ge 3) { throw }

                $retryAfter = $null
                if ($response.Headers -is [System.Collections.IDictionary] -or $response.Headers -is [System.Net.WebHeaderCollection]) {
                    $retryAfter = [string]$response.Headers['Retry-After']
                }
                elseif ($response.Headers -and $response.Headers.RetryAfter) {
                    $retryAfter = [string]$response.Headers.RetryAfter
                }

                $delay = $attempt + 1
                $seconds = [long]0
                $date = [DateTimeOffset]::MinValue
                if ($retryAfter -and [long]::TryParse($retryAfter, [ref]$seconds) -and $seconds -ge 0) {
                    $delay = $seconds
                }
                elseif ($retryAfter -and [DateTimeOffset]::TryParse($retryAfter, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AllowWhiteSpaces, [ref]$date)) {
                    $delay = [Math]::Max(0, [Math]::Ceiling(($date - [DateTimeOffset]::UtcNow).TotalSeconds))
                }
                if ($delay -gt 60) {
                    if ($response -is [System.IDisposable]) { $response.Dispose() }
                    throw "UniFi returned HTTP 429 with Retry-After greater than 60 seconds; retry later."
                }
                if ($response -is [System.IDisposable]) { $response.Dispose() }
                Start-Sleep -Seconds $delay
            }
        }
    }
    finally {
        if ($PSVersionTable.PSVersion.Major -lt 6 -and $IgnoreCertificateErrors) {
            [System.Net.ServicePointManager]::ServerCertificateValidationCallback = $oldCallback
        }
    }
}

function Get-UniFiNetworkCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$ApiKey,
        [bool]$IgnoreCertificateErrors = $false,
        [string]$PinnedCertificateSha256,
        [int]$PageSize = 200
    )

    $results = New-Object 'System.Collections.Generic.List[object]'
    $offset = 0
    do {
        $separator = if ($Url.Contains('?')) { '&' } else { '?' }
        $pageUrl = "${Url}${separator}offset=$offset&limit=$PageSize"
        $page = Invoke-UniFiNetworkApi -Uri $pageUrl -ApiKey $ApiKey -IgnoreCertificateErrors $IgnoreCertificateErrors -PinnedCertificateSha256 $PinnedCertificateSha256
        foreach ($row in @($page.data)) { $results.Add($row) }
        $total = if ($null -ne $page.totalCount) { [int]$page.totalCount } else { $results.Count }
        $offset += @($page.data).Count
    } while ($offset -lt $total -and @($page.data).Count -gt 0)

    return $results.ToArray()
}

function New-UniFiHealthComparison {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][string]$Expected)

    $comparison = @{
        JsonPathQuery  = "['state']"
        AttributeType  = 1
        ComparisonType = 3
        CompareValue   = $Expected
    }
    return ConvertTo-Json -InputObject @($comparison) -Compress
}

function Get-UniFiObjectValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object]$InputObject,
        [Parameter(Mandatory = $true)][string[]]$Name
    )

    foreach ($propertyName in $Name) {
        if ($InputObject -is [System.Collections.IDictionary] -and $InputObject.Contains($propertyName)) {
            return $InputObject[$propertyName]
        }
        $property = $InputObject.PSObject.Properties[$propertyName]
        if ($property) { return $property.Value }
    }
    return $null
}

function New-UniFiInventoryRow {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Type,
        [string]$Site,
        [string]$Name,
        [string]$State,
        [string]$Address,
        [string]$MACAddress,
        [string]$Model,
        [string]$Firmware,
        [string]$Network,
        [string]$VLAN,
        [string]$Category,
        [string]$Enabled,
        [string]$CPU,
        [string]$Memory,
        [string]$UptimeSeconds,
        [string]$RadioRetryPct,
        [string]$Insight,
        [string]$Severity,
        [string]$ObjectId
    )

    [PSCustomObject]@{
        Type          = $Type
        Site          = $Site
        Name          = $Name
        State         = $State
        Address       = $Address
        MACAddress    = $MACAddress
        Model         = $Model
        Firmware      = $Firmware
        Network       = $Network
        VLAN          = $VLAN
        Category      = $Category
        Enabled       = $Enabled
        CPU           = $CPU
        Memory        = $Memory
        UptimeSeconds = $UptimeSeconds
        RadioRetryPct = $RadioRetryPct
        Insight       = $Insight
        Severity      = $Severity
        ObjectId      = $ObjectId
    }
}

function Get-UniFiOptionalCollection {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [Parameter(Mandatory = $true)][string]$ApiKey,
        [string]$Label,
        [bool]$IgnoreCertificateErrors = $false,
        [string]$PinnedCertificateSha256
    )

    try {
        return @(Get-UniFiNetworkCollection -Url $Url -ApiKey $ApiKey -IgnoreCertificateErrors $IgnoreCertificateErrors -PinnedCertificateSha256 $PinnedCertificateSha256)
    }
    catch {
        Write-Verbose "Optional UniFi inventory '$Label' is unavailable at '$Url': $($_.Exception.Message)"
        return @()
    }
}

function Find-UniFiWUGDeviceMatch {
    [CmdletBinding()]
    param([Parameter(Mandatory = $true)][object]$Device)

    $match = Find-WUGDiscoveryDeviceMatch -Name $Device.DisplayName -Address $Device.Address -AlternateName $Device.Name
    if ($match.LookupFailed) { throw "WUG inventory-device lookup failed for '$($Device.DisplayName)': $($match.Error)" }
    if ($match.Found) { return $match }
    if (-not (Get-Command -Name 'Get-WUGDevice' -ErrorAction SilentlyContinue)) {
        . (Join-Path $PSScriptRoot '..\..\functions\Get-WUGDevice.ps1')
    }
    $nameMatches = @(Get-WUGDevice -SearchValue $Device.Name -ErrorAction Stop |
        Where-Object { $_.name -eq $Device.Name -or $_.displayName -eq $Device.Name -or $_.hostName -eq $Device.Name })
    if ($nameMatches.Count -gt 1) { throw "Multiple WUG devices match UniFi device '$($Device.Name)'; refusing to choose one." }
    if ($nameMatches.Count -eq 1) {
        $match.Device = $nameMatches[0]
        $match.Found = $true
    }
    return $match
}

if (-not (Get-Command -Name 'Register-DiscoveryProvider' -ErrorAction SilentlyContinue)) {
    $helpersPath = Join-Path $PSScriptRoot 'DiscoveryHelpers.ps1'
    if (-not (Test-Path $helpersPath)) { throw 'DiscoveryHelpers.ps1 is required.' }
    . $helpersPath
}

Register-DiscoveryProvider -Name 'UniFi' `
    -MatchAttribute 'DiscoveryHelper.UniFi' `
    -AuthType 'BearerToken' `
    -DefaultPort 443 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $false `
    -DiscoverScript {
        param($ctx)

        $apiKey = if ($ctx.Credential -and $ctx.Credential.ApiToken) { [string]$ctx.Credential.ApiToken } else { [string]$ctx.AttributeValue }
        if (-not $apiKey) { throw 'A local UniFi Network API key is required.' }

        $apiPrefix = '/proxy/network/integration'
        if ($ctx.Options -and $ctx.Options.ApiPathPrefix) {
            $apiPrefix = '/' + ([string]$ctx.Options.ApiPathPrefix).Trim('/')
        }
        $apiBase = $ctx.BaseUri.TrimEnd('/') + $apiPrefix.TrimEnd('/') + '/v1'
        $ignoreCert = [bool]$ctx.IgnoreCertErrors
        $certificatePin = [string]$ctx.PinnedCertificateSha256

        Write-Host "UniFi: checking API at $apiBase/info ..." -ForegroundColor Cyan
        $info = Invoke-UniFiNetworkApi -Uri "$apiBase/info" -ApiKey $apiKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin
        if (-not $info.applicationVersion) { throw 'UniFi API did not return applicationVersion from /v1/info.' }
        Write-Host "UniFi API is responding (application version $($info.applicationVersion))." -ForegroundColor Green

        Write-Host 'UniFi: retrieving sites and pending-adoption inventory ...' -ForegroundColor Cyan
        $sites = @(Get-UniFiNetworkCollection -Url "$apiBase/sites" -ApiKey $apiKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin)
        if ($sites.Count -eq 0) { throw 'UniFi Network API returned no sites.' }
        Write-Host "UniFi: found $($sites.Count) site(s)." -ForegroundColor Green

        $maxDevicesPerSite = 100
        if ($ctx.Options -and $ctx.Options.MaxDevicesPerSite) {
            $maxDevicesPerSite = [Math]::Max(1, [int]$ctx.Options.MaxDevicesPerSite)
        }

        $header = "X-API-KEY: $apiKey"
        $items = New-Object 'System.Collections.Generic.List[object]'
        $inventoryRows = New-Object 'System.Collections.Generic.List[object]'
        $adoptedDevices = New-Object 'System.Collections.Generic.List[object]'
        $monitorLimitSites = New-Object 'System.Collections.Generic.List[string]'
        $pendingDevices = @()
        $pendingDevicesSupported = $true
        try {
            $pendingDevices = @(Get-UniFiNetworkCollection -Url "$apiBase/pending-devices" -ApiKey $apiKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin)
        }
        catch {
            $pendingDevicesSupported = $false
            Write-Verbose "Pending-adoption inventory is unavailable: $($_.Exception.Message)"
        }
        if ($pendingDevicesSupported) {
            Write-Host "UniFi: found $($pendingDevices.Count) device(s) pending adoption." -ForegroundColor Gray
        }
        else {
            Write-Warning 'UniFi: pending-adoption inventory is unavailable; continuing with adopted devices.'
        }
        foreach ($pending in $pendingDevices) {
            $pendingName = [string](Get-UniFiObjectValue -InputObject $pending -Name @('name', 'model', 'macAddress'))
            $pendingFeatures = @(Get-UniFiObjectValue -InputObject $pending -Name @('features')) -join ', '
            [void]$inventoryRows.Add((New-UniFiInventoryRow `
                -Type 'Pending Device' -Name $pendingName -State 'Pending Adoption' `
                -Address ([string]$pending.ipAddress) -MACAddress ([string]$pending.macAddress) `
                -Model ([string]$pending.model) -Firmware ([string]$pending.firmwareVersion) `
                -Category $pendingFeatures -Insight 'Adoption required' -Severity 'Warning' `
                -ObjectId ([string]$pending.macAddress)))
        }
        $activeBase = @{
            RestApiMethod                  = 'GET'
            RestApiTimeoutMs               = 30000
            RestApiIgnoreCertErrors        = $(if ($ignoreCert) { '1' } else { '0' })
            RestApiUseAnonymous            = '1'
            RestApiCustomHeader            = $header
            RestApiDownIfResponseCodeIsIn  = '[400,401,403,404,500,502,503]'
            RestApiComparisonList          = '[]'
        }
        $perfBase = @{
            RestApiHttpMethod              = 'GET'
            RestApiHttpTimeoutMs           = 30000
            RestApiIgnoreCertErrors        = $(if ($ignoreCert) { '1' } else { '0' })
            RestApiUseAnonymousAccess      = '1'
            RestApiCustomHeader            = $header
        }

        [void]$items.Add((New-DiscoveredItem `
            -Name "UniFi - $($ctx.DeviceName) API Health" `
            -ItemType 'ActiveMonitor' -MonitorType 'RestApi' `
            -MonitorParams (@{ RestApiUrl = "$apiBase/info" } + $activeBase) `
            -UniqueKey "UniFi:$($ctx.DeviceIP):active:api" -DeviceId $ctx.DeviceId `
            -Attributes @{ 'UniFi.ApplicationVersion' = [string]$info.applicationVersion } `
            -Tags @('unifi', 'active', 'controller')))

        $siteIndex = 0
        foreach ($site in $sites) {
            $siteIndex++
            $siteId = [string]$site.id
            if (-not $siteId) { continue }
            $siteSegment = [uri]::EscapeDataString($siteId)
            $siteName = if ($site.name) { [string]$site.name } else { $siteId }
            $siteUrl = "$apiBase/sites/$siteSegment"
            $devicesUrl = "$siteUrl/devices"
            $clientsUrl = "$siteUrl/clients"

            Write-Host "UniFi: collecting site $siteIndex/$($sites.Count) '$siteName' ..." -ForegroundColor Cyan
            $devices = @(Get-UniFiNetworkCollection -Url $devicesUrl -ApiKey $apiKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin)
            $clients = @(Get-UniFiOptionalCollection -Url $clientsUrl -ApiKey $apiKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin -Label "$siteName clients")
            $networks = @(Get-UniFiOptionalCollection -Url "$siteUrl/networks" -ApiKey $apiKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin -Label "$siteName networks")
            $wifiBroadcasts = @(Get-UniFiOptionalCollection -Url "$siteUrl/wifi/broadcasts" -ApiKey $apiKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin -Label "$siteName Wi-Fi broadcasts")
            $wans = @(Get-UniFiOptionalCollection -Url "$siteUrl/wans" -ApiKey $apiKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin -Label "$siteName WANs")
            $deviceInventoryById = @{}
            Write-Host "  Site inventory: $($devices.Count) adopted devices, $($clients.Count) clients, $($networks.Count) networks, $($wifiBroadcasts.Count) Wi-Fi broadcasts, $($wans.Count) WANs." -ForegroundColor Gray

            foreach ($client in $clients) {
                $clientName = [string](Get-UniFiObjectValue -InputObject $client -Name @('name', 'hostname', 'id'))
                [void]$inventoryRows.Add((New-UniFiInventoryRow `
                    -Type 'Connected Client' -Site $siteName -Name $clientName -State 'Connected' `
                    -Address ([string]$client.ipAddress) -Category ([string]$client.type) `
                    -Network ([string]$client.access.type) -ObjectId ([string]$client.id)))
            }

            foreach ($network in $networks) {
                $networkName = [string](Get-UniFiObjectValue -InputObject $network -Name @('name', 'id'))
                $networkState = if ($network.enabled -eq $false) { 'Disabled' } else { 'Enabled' }
                $networkInsight = if ($network.default) { 'Default network' } else { '' }
                [void]$inventoryRows.Add((New-UniFiInventoryRow `
                    -Type 'Network' -Site $siteName -Name $networkName -State $networkState `
                    -VLAN ([string]$network.vlanId) -Category ([string]$network.management) `
                    -Enabled ([string]$network.enabled) -Insight $networkInsight `
                    -ObjectId ([string]$network.id)))
            }

            foreach ($broadcast in $wifiBroadcasts) {
                $broadcastName = [string](Get-UniFiObjectValue -InputObject $broadcast -Name @('name', 'id'))
                $broadcastState = if ($broadcast.enabled -eq $false) { 'Disabled' } else { 'Enabled' }
                $broadcastInsight = if ($broadcast.enabled -eq $false) { 'Wi-Fi network disabled' } else { '' }
                [void]$inventoryRows.Add((New-UniFiInventoryRow `
                    -Type 'Wi-Fi Broadcast' -Site $siteName -Name $broadcastName -State $broadcastState `
                    -Network ([string]$broadcast.network.type) -Category ([string]$broadcast.securityConfiguration.type) `
                    -Enabled ([string]$broadcast.enabled) -Insight $broadcastInsight `
                    -Severity $(if ($broadcast.enabled -eq $false) { 'Warning' } else { '' }) `
                    -ObjectId ([string]$broadcast.id)))
            }

            foreach ($wan in $wans) {
                [void]$inventoryRows.Add((New-UniFiInventoryRow `
                    -Type 'WAN' -Site $siteName -Name ([string](Get-UniFiObjectValue -InputObject $wan -Name @('name', 'id'))) `
                    -State 'Configured' -ObjectId ([string]$wan.id)))
            }

            $siteCollections = @(
                @{ Type = 'Device Tag'; Path = 'device-tags' }
                @{ Type = 'Firewall Policy'; Path = 'firewall/policies' }
                @{ Type = 'Firewall Zone'; Path = 'firewall/zones' }
                @{ Type = 'ACL Rule'; Path = 'acl-rules' }
                @{ Type = 'DNS Policy'; Path = 'dns/policies' }
                @{ Type = 'Traffic Matching List'; Path = 'traffic-matching-lists' }
                @{ Type = 'VPN Server'; Path = 'vpn/servers' }
                @{ Type = 'Site-to-Site VPN'; Path = 'vpn/site-to-site-tunnels' }
                @{ Type = 'Switch LAG'; Path = 'switching/lags' }
                @{ Type = 'MC-LAG Domain'; Path = 'switching/mc-lag-domains' }
                @{ Type = 'Switch Stack'; Path = 'switching/switch-stacks' }
            )
            foreach ($collection in $siteCollections) {
                $resources = @(Get-UniFiOptionalCollection -Url "$siteUrl/$($collection.Path)" -ApiKey $apiKey `
                    -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin -Label "$siteName $($collection.Type)")
                foreach ($resource in $resources) {
                    $resourceName = [string](Get-UniFiObjectValue -InputObject $resource -Name @('name', 'displayName', 'id'))
                    $resourceId = [string](Get-UniFiObjectValue -InputObject $resource -Name @('id', 'uuid', 'name'))
                    $resourceEnabled = Get-UniFiObjectValue -InputObject $resource -Name @('enabled')
                    $resourceState = [string](Get-UniFiObjectValue -InputObject $resource -Name @('state', 'status'))
                    if (-not $resourceState -and $null -ne $resourceEnabled) {
                        $resourceState = if ($resourceEnabled) { 'Enabled' } else { 'Disabled' }
                    }
                    [void]$inventoryRows.Add((New-UniFiInventoryRow `
                        -Type $collection.Type -Site $siteName -Name $resourceName -State $resourceState `
                        -Enabled ([string]$resourceEnabled) -ObjectId $resourceId))
                }
            }

            $onlineDevices = @($devices | Where-Object { $_.state -eq 'ONLINE' }).Count
            $offlineDevices = $devices.Count - $onlineDevices
            $siteInsight = @()
            if ($offlineDevices -gt 0) { $siteInsight += "$offlineDevices adopted device(s) offline" }
            $siteSeverity = if ($offlineDevices -gt 0) { 'Critical' } else { 'Normal' }
            [void]$inventoryRows.Add((New-UniFiInventoryRow `
                -Type 'Site Summary' -Site $siteName -Name $siteName -State 'Inventory Complete' `
                -Category "$($devices.Count) devices; $($clients.Count) clients; $($networks.Count) networks; $($wifiBroadcasts.Count) Wi-Fi; $($wans.Count) WANs" `
                -Insight ($siteInsight -join '; ') -Severity $siteSeverity -ObjectId $siteId))

            [void]$items.Add((New-DiscoveredItem `
                -Name "UniFi - $($ctx.DeviceName) - $siteName Connected Clients" `
                -ItemType 'PerformanceMonitor' -MonitorType 'RestApi' `
                -MonitorParams (@{ RestApiUrl = "${clientsUrl}?offset=0&limit=1"; RestApiJsonPath = '$.totalCount' } + $perfBase) `
                -UniqueKey "UniFi:$($ctx.DeviceIP):site:${siteId}:clients" -DeviceId $ctx.DeviceId `
                -Tags @('unifi', 'performance', 'clients')))

            [void]$items.Add((New-DiscoveredItem `
                -Name "UniFi - $($ctx.DeviceName) - $siteName Adopted Devices" `
                -ItemType 'PerformanceMonitor' -MonitorType 'RestApi' `
                -MonitorParams (@{ RestApiUrl = "$devicesUrl`?offset=0&limit=1"; RestApiJsonPath = '$.totalCount' } + $perfBase) `
                -UniqueKey "UniFi:$($ctx.DeviceIP):site:${siteId}:devicecount" -DeviceId $ctx.DeviceId `
                -Tags @('unifi', 'performance', 'devices')))

            foreach ($device in $devices) {
                $deviceId = [string]$device.id
                if (-not $deviceId) { continue }
                $deviceName = if ($device.name) { [string]$device.name } else { [string]$device.macAddress }
                if (-not $deviceName) { $deviceName = $deviceId }
                $featureObject = Get-UniFiObjectValue -InputObject $device -Name @('features')
                $featureNames = @()
                if ($featureObject -is [string]) { $featureNames = @($featureObject) }
                elseif ($featureObject -is [System.Collections.IEnumerable]) { $featureNames = @($featureObject | ForEach-Object { [string]$_ }) }
                elseif ($featureObject) { $featureNames = @($featureObject.PSObject.Properties.Name) }
                $deviceType = if ($featureNames -contains 'accessPoint') { 'Access Point' }
                    elseif ($featureNames -contains 'switching') { 'Switch' }
                    elseif ([string]$device.model -match '(?i)UDM|UXG|USG') { 'Gateway' }
                    else { 'UniFi Device' }

                $deviceInsights = @()
                if ($device.state -and $device.state -ne 'ONLINE') { $deviceInsights += "Device state: $($device.state)" }
                if ($device.firmwareUpdatable) { $deviceInsights += 'Firmware update available' }
                $deviceSeverity = if ($device.state -and $device.state -ne 'ONLINE') { 'Critical' }
                    elseif ($device.firmwareUpdatable) { 'Warning' }
                    else { 'Normal' }
                $deviceRow = New-UniFiInventoryRow `
                    -Type 'Adopted Device' -Site $siteName -Name $deviceName -State ([string]$device.state) `
                    -Address ([string]$device.ipAddress) -MACAddress ([string]$device.macAddress) `
                    -Model ([string]$device.model) -Firmware ([string]$device.firmwareVersion) `
                    -Category $deviceType -Insight ($deviceInsights -join '; ') -Severity $deviceSeverity `
                    -ObjectId $deviceId
                [void]$inventoryRows.Add($deviceRow)

                $deviceAttributes = [ordered]@{
                    'UniFi.Site' = $siteName
                    'UniFi.SiteId' = $siteId
                    'UniFi.AdoptedDeviceId' = $deviceId
                    'UniFi.DeviceType' = $deviceType
                    'UniFi.MACAddress' = [string]$device.macAddress
                    'UniFi.Model' = [string]$device.model
                    'UniFi.FirmwareVersion' = [string]$device.firmwareVersion
                    'UniFi.FirmwareUpdateAvailable' = [string][bool]$device.firmwareUpdatable
                    'UniFi.State' = [string]$device.state
                    'UniFi.IPAddress' = [string]$device.ipAddress
                }
                $inventoryDevice = [PSCustomObject]@{
                    ApiDeviceId = $deviceId
                    SiteId = $siteId
                    SiteName = $siteName
                    Name = $deviceName
                    DisplayName = "UniFi - $siteName - $deviceName"
                    Address = [string]$device.ipAddress
                    MACAddress = [string]$device.macAddress
                    Model = [string]$device.model
                    DeviceType = $deviceType
                    State = [string]$device.state
                    Row = $deviceRow
                    Attributes = $deviceAttributes
                }
                $deviceInventoryById[$deviceId] = $inventoryDevice
                [void]$adoptedDevices.Add($inventoryDevice)
            }

            $devicesForMonitors = @($devices)
            if ($devicesForMonitors.Count -gt $maxDevicesPerSite) {
                Write-Warning "Site '$siteName' has $($devices.Count) devices; limiting per-device monitors to $maxDevicesPerSite."
                [void]$monitorLimitSites.Add($siteName)
                $devicesForMonitors = @($devicesForMonitors | Select-Object -First $maxDevicesPerSite)
            }

            foreach ($device in $devicesForMonitors) {
                $deviceId = [string]$device.id
                if (-not $deviceId) { continue }
                $deviceSegment = [uri]::EscapeDataString($deviceId)
                $deviceName = if ($device.name) { [string]$device.name } else { [string]$device.macAddress }
                if (-not $deviceName) { $deviceName = $deviceId }
                $deviceUrl = "$siteUrl/devices/$deviceSegment"
                $statsUrl = "$deviceUrl/statistics/latest"
                $safeName = "$($ctx.DeviceName) - $siteName - $deviceName"

                Write-Verbose "UniFi: reading detail and statistics for '$siteName / $deviceName'."
                $deviceDetails = $device
                try {
                    $deviceDetails = Invoke-UniFiNetworkApi -Uri $deviceUrl -ApiKey $apiKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin
                }
                catch {
                    Write-Verbose "Could not read details for UniFi device '$deviceName': $($_.Exception.Message)"
                }
                $stats = $null
                try {
                    $stats = Invoke-UniFiNetworkApi -Uri $statsUrl -ApiKey $apiKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin
                }
                catch {
                    Write-Verbose "Could not read latest statistics for UniFi device '$deviceName': $($_.Exception.Message)"
                }

                $inventoryDevice = $deviceInventoryById[$deviceId]
                $inventoryDevice.Row.Category = "$($inventoryDevice.DeviceType)"
                if ($stats) {
                    if ($null -ne $stats.cpuUtilizationPct) { $inventoryDevice.Row.CPU = [string]$stats.cpuUtilizationPct }
                    if ($null -ne $stats.memoryUtilizationPct) { $inventoryDevice.Row.Memory = [string]$stats.memoryUtilizationPct }
                    if ($null -ne $stats.uptimeSec) { $inventoryDevice.Row.UptimeSeconds = [string]$stats.uptimeSec }
                    if ($stats.lastHeartbeatAt) { $inventoryDevice.Attributes['UniFi.LastHeartbeatAt'] = [string]$stats.lastHeartbeatAt }
                    if ($null -ne $stats.cpuUtilizationPct) { $inventoryDevice.Attributes['UniFi.CPUUtilizationPct'] = [string]$stats.cpuUtilizationPct }
                    if ($null -ne $stats.memoryUtilizationPct) { $inventoryDevice.Attributes['UniFi.MemoryUtilizationPct'] = [string]$stats.memoryUtilizationPct }
                    if ($null -ne $stats.uptimeSec) { $inventoryDevice.Attributes['UniFi.UptimeSeconds'] = [string]$stats.uptimeSec }

                    $radioStats = @($stats.interfaces.radios)
                    $retryValues = @($radioStats | Where-Object { $null -ne $_.txRetriesPct } | ForEach-Object { [double]$_.txRetriesPct })
                    if ($retryValues.Count -gt 0) {
                        $retryAverage = [Math]::Round(($retryValues | Measure-Object -Average).Average, 1)
                        $inventoryDevice.Row.RadioRetryPct = [string]$retryAverage
                        $inventoryDevice.Attributes['UniFi.RadioTxRetriesPct'] = [string]$retryAverage
                    }

                    $insights = @()
                    if ($inventoryDevice.Row.Insight) { $insights += $inventoryDevice.Row.Insight }
                    if ($stats.cpuUtilizationPct -ge 85) { $insights += "High CPU ($($stats.cpuUtilizationPct)%)" }
                    if ($stats.memoryUtilizationPct -ge 85) { $insights += "High memory ($($stats.memoryUtilizationPct)%)" }
                    if ($retryValues.Count -gt 0 -and $retryAverage -ge 25) { $insights += "High radio retries ($retryAverage%)" }
                    $inventoryDevice.Row.Insight = $insights -join '; '
                    if ($stats.cpuUtilizationPct -ge 95 -or $stats.memoryUtilizationPct -ge 95) {
                        $inventoryDevice.Row.Severity = 'Critical'
                    }
                    elseif (($stats.cpuUtilizationPct -ge 85) -or ($stats.memoryUtilizationPct -ge 85) -or ($retryValues.Count -gt 0 -and $retryAverage -ge 25)) {
                        if ($inventoryDevice.Row.Severity -ne 'Critical') { $inventoryDevice.Row.Severity = 'Warning' }
                    }
                }
                $portCount = @($deviceDetails.interfaces.ports | Where-Object { $null -ne $_ }).Count
                $radioCount = @($deviceDetails.interfaces.radios | Where-Object { $null -ne $_ }).Count
                if ($radioCount -eq 0 -and $stats) {
                    $radioCount = @($stats.interfaces.radios | Where-Object { $null -ne $_ }).Count
                }
                $inventoryDevice.Attributes['UniFi.PortCount'] = [string]$portCount
                $inventoryDevice.Attributes['UniFi.RadioCount'] = [string]$radioCount
                $inventoryDevice.Row.Category = "$($inventoryDevice.DeviceType); $portCount ports; $radioCount radios"
                if ($deviceDetails.adoptedAt) { $inventoryDevice.Attributes['UniFi.AdoptedAt'] = [string]$deviceDetails.adoptedAt }
                if ($deviceDetails.provisionedAt) { $inventoryDevice.Attributes['UniFi.ProvisionedAt'] = [string]$deviceDetails.provisionedAt }
                if ($deviceDetails.uplink.deviceId) { $inventoryDevice.Attributes['UniFi.UplinkDeviceId'] = [string]$deviceDetails.uplink.deviceId }

                $deviceActive = $activeBase.Clone()
                $deviceActive['RestApiUrl'] = $deviceUrl
                $deviceActive['RestApiComparisonList'] = New-UniFiHealthComparison -Expected 'ONLINE'
                [void]$items.Add((New-DiscoveredItem `
                    -Name "UniFi - $safeName Online" `
                    -ItemType 'ActiveMonitor' -MonitorType 'RestApi' `
                    -MonitorParams $deviceActive `
                    -UniqueKey "UniFi:$($ctx.DeviceIP):site:${siteId}:device:${deviceId}:online" -DeviceId $ctx.DeviceId `
                    -Attributes @{ 'UniFi.Site' = $siteName; 'UniFi.SiteId' = $siteId; 'UniFi.AdoptedDeviceId' = $deviceId; 'UniFi.DeviceIP' = [string]$device.ipAddress; 'UniFi.Model' = [string]$device.model } `
                    -Tags @('unifi', 'active', 'device')))

                $deviceMetrics = @(
                    @{ Name = 'CPU'; Path = '$.cpuUtilizationPct'; Tag = 'cpu' }
                    @{ Name = 'Memory'; Path = '$.memoryUtilizationPct'; Tag = 'memory' }
                    @{ Name = 'Uptime'; Path = '$.uptimeSec'; Tag = 'uptime' }
                    @{ Name = 'Uplink RX'; Path = '$.uplink.rxRateBps'; Tag = 'network'; Key = 'uplink-rx' }
                    @{ Name = 'Uplink TX'; Path = '$.uplink.txRateBps'; Tag = 'network'; Key = 'uplink-tx' }
                )
                if ($stats -and @($stats.interfaces.radios | Where-Object { $null -ne $_ }).Count -gt 0 -and
                    $null -ne $stats.interfaces.radios[0].txRetriesPct) {
                    $deviceMetrics += @{ Name = 'Radio TX Retries'; Path = '$.interfaces.radios[0].txRetriesPct'; Tag = 'wireless' }
                }
                foreach ($metric in $deviceMetrics) {
                    $metricKey = if ($metric.Key) { $metric.Key } else { $metric.Tag }
                    $devicePerf = $perfBase.Clone()
                    $devicePerf['RestApiUrl'] = $statsUrl
                    $devicePerf['RestApiJsonPath'] = $metric.Path
                    [void]$items.Add((New-DiscoveredItem `
                        -Name "UniFi - $safeName $($metric.Name)" `
                        -ItemType 'PerformanceMonitor' -MonitorType 'RestApi' `
                        -MonitorParams $devicePerf `
                        -UniqueKey "UniFi:$($ctx.DeviceIP):site:${siteId}:device:${deviceId}:$metricKey" -DeviceId $ctx.DeviceId `
                        -Attributes @{ 'UniFi.Site' = $siteName; 'UniFi.SiteId' = $siteId; 'UniFi.AdoptedDeviceId' = $deviceId; 'UniFi.Model' = [string]$device.model } `
                        -Tags @('unifi', 'performance', $metric.Tag)))
                }
            }
        }

        if ($ctx.Options -and $ctx.Options.IncludeProtect) {
            $protectKey = if ($ctx.Credential.ProtectApiToken) { [string]$ctx.Credential.ProtectApiToken } else { $apiKey }
            $protectBase = $ctx.BaseUri.TrimEnd('/') + '/proxy/protect/integration/v1'
            $protectInfo = Invoke-UniFiNetworkApi -Uri "$protectBase/meta/info" -ApiKey $protectKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin
            if (-not $protectInfo.applicationVersion) { throw 'Protect API did not return applicationVersion from /v1/meta/info.' }
            $protectActiveBase = $activeBase.Clone()
            $protectActiveBase['RestApiCustomHeader'] = "X-API-KEY: $protectKey"
            $protectCount = 0
            foreach ($collection in @(
                @{ Path = 'cameras'; Type = 'Camera' }
                @{ Path = 'sensors'; Type = 'Sensor' }
                @{ Path = 'lights'; Type = 'Light' }
                @{ Path = 'bridges'; Type = 'Bridge' }
                @{ Path = 'link-stations'; Type = 'Link Station' }
            )) {
                $collectionUrl = "$protectBase/$($collection.Path)"
                $protectDevices = @((Invoke-UniFiNetworkApi -Uri $collectionUrl -ApiKey $protectKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin) |
                    Where-Object { $null -ne $_ })
                foreach ($protectDevice in $protectDevices) {
                    $protectId = [string]$protectDevice.id
                    if (-not $protectId) { throw "Protect $($collection.Type) response is missing an id." }
                    $protectName = [string](Get-UniFiObjectValue -InputObject $protectDevice -Name @('name', 'mac', 'id'))
                    $protectState = [string]$protectDevice.state
                    if (-not $protectState) { throw "Protect $($collection.Type) '$protectName' response is missing a state." }
                    $detailUrl = "$collectionUrl/$([uri]::EscapeDataString($protectId))"
                    $detail = Invoke-UniFiNetworkApi -Uri $detailUrl -ApiKey $protectKey -IgnoreCertificateErrors $ignoreCert -PinnedCertificateSha256 $certificatePin
                    if ([string]$detail.id -ne $protectId -or -not $detail.state) {
                        throw "Protect $($collection.Type) '$protectName' detail response is invalid."
                    }
                    $protectState = [string]$detail.state
                    [void]$inventoryRows.Add((New-UniFiInventoryRow `
                        -Type "Protect $($collection.Type)" -Name $protectName -State $protectState `
                        -MACAddress ([string]$protectDevice.mac) -Model ([string]$protectDevice.type) `
                        -Category $collection.Type -Severity $(if ($protectState -eq 'CONNECTED') { 'Normal' } else { 'Critical' }) `
                        -ObjectId $protectId))
                    $protectActive = $protectActiveBase.Clone()
                    $protectActive['RestApiUrl'] = $detailUrl
                    $protectActive['RestApiComparisonList'] = New-UniFiHealthComparison -Expected 'CONNECTED'
                    [void]$items.Add((New-DiscoveredItem `
                        -Name "UniFi Protect - $($ctx.DeviceName) - $($collection.Type) - $protectName - $protectId Connected" `
                        -ItemType 'ActiveMonitor' -MonitorType 'RestApi' -MonitorParams $protectActive `
                        -UniqueKey "UniFi:$($ctx.DeviceIP):protect:$($collection.Path):$protectId" -DeviceId $ctx.DeviceId `
                        -Attributes @{ 'UniFi.ProtectDeviceId' = $protectId; 'UniFi.ProtectDeviceType' = $collection.Type } `
                        -Tags @('unifi', 'protect', 'active')))
                    $protectCount++
                }
            }
            Write-Host "UniFi Protect: found $protectCount device(s); health monitors will be assigned to the controller." -ForegroundColor Green
        }

        if ($pendingDevicesSupported) {
            [void]$items.Add((New-DiscoveredItem `
                -Name "UniFi - $($ctx.DeviceName) Pending Adoption Count" `
                -ItemType 'PerformanceMonitor' -MonitorType 'RestApi' `
                -MonitorParams (@{ RestApiUrl = "$apiBase/pending-devices?offset=0&limit=1"; RestApiJsonPath = '$.totalCount' } + $perfBase) `
                -UniqueKey "UniFi:$($ctx.DeviceIP):pending-devices" -DeviceId $ctx.DeviceId `
                -Tags @('unifi', 'performance', 'adoption')))
        }

        $onlineDeviceCount = @($adoptedDevices | Where-Object { $_.State -eq 'ONLINE' }).Count
        $offlineDeviceCount = $adoptedDevices.Count - $onlineDeviceCount
        $firmwareUpdateCount = @($adoptedDevices | Where-Object { $_.Attributes['UniFi.FirmwareUpdateAvailable'] -eq 'True' }).Count
        $inventoryCounts = @{}
        foreach ($row in $inventoryRows) {
            if (-not $inventoryCounts.ContainsKey($row.Type)) { $inventoryCounts[$row.Type] = 0 }
            $inventoryCounts[$row.Type]++
        }
        foreach ($inventoryType in @('Connected Client', 'Network', 'Wi-Fi Broadcast', 'WAN', 'Firewall Policy', 'Firewall Zone', 'ACL Rule', 'DNS Policy', 'VPN Server', 'Site-to-Site VPN', 'Switch LAG', 'MC-LAG Domain', 'Switch Stack')) {
            if (-not $inventoryCounts.ContainsKey($inventoryType)) { $inventoryCounts[$inventoryType] = 0 }
        }
        $clientTypeCounts = @($inventoryRows | Where-Object { $_.Type -eq 'Connected Client' } |
            Group-Object -Property Category | ForEach-Object { "$($_.Name)=$($_.Count)" }) -join '; '
        $summaryInsights = @()
        if ($offlineDeviceCount -gt 0) { $summaryInsights += "$offlineDeviceCount adopted device(s) offline" }
        if ($pendingDevices.Count -gt 0) { $summaryInsights += "$($pendingDevices.Count) device(s) pending adoption" }
        if ($firmwareUpdateCount -gt 0) { $summaryInsights += "$firmwareUpdateCount firmware update(s) available" }
        $summarySeverity = if ($offlineDeviceCount -gt 0) { 'Critical' }
            elseif ($pendingDevices.Count -gt 0 -or $firmwareUpdateCount -gt 0) { 'Warning' }
            else { 'Normal' }
        [void]$inventoryRows.Add((New-UniFiInventoryRow `
            -Type 'Controller Summary' -Name ([string]$ctx.DeviceName) -State 'Inventory Complete' `
            -Category "$($sites.Count) sites; $($adoptedDevices.Count) adopted devices; $($inventoryCounts['Connected Client']) clients" `
            -Insight ($summaryInsights -join '; ') -Severity $summarySeverity -ObjectId ([string]$ctx.DeviceIP)))

        $controllerAttributes = @{
            'UniFi.ApplicationVersion' = [string]$info.applicationVersion
            'UniFi.LastInventoryScan' = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
            'UniFi.SiteCount' = [string]$sites.Count
            'UniFi.AdoptedDeviceCount' = [string]$adoptedDevices.Count
            'UniFi.OnlineDeviceCount' = [string]$onlineDeviceCount
            'UniFi.OfflineDeviceCount' = [string]$offlineDeviceCount
            'UniFi.PendingAdoptionCount' = [string]$pendingDevices.Count
            'UniFi.FirmwareUpdateCount' = [string]$firmwareUpdateCount
            'UniFi.ConnectedClientCount' = [string]$inventoryCounts['Connected Client']
            'UniFi.NetworkCount' = [string]$inventoryCounts['Network']
            'UniFi.WiFiBroadcastCount' = [string]$inventoryCounts['Wi-Fi Broadcast']
            'UniFi.WANCount' = [string]$inventoryCounts['WAN']
            'UniFi.ClientTypeCounts' = [string]$clientTypeCounts
        }
        if ($ctx.Options -and $ctx.Options.IncludeProtect) {
            $controllerAttributes['UniFi.ProtectApplicationVersion'] = [string]$protectInfo.applicationVersion
            $controllerAttributes['UniFi.ProtectDeviceCount'] = [string]$protectCount
        }
        foreach ($attributeType in @('Firewall Policy', 'Firewall Zone', 'ACL Rule', 'DNS Policy', 'VPN Server', 'Site-to-Site VPN', 'Switch LAG', 'MC-LAG Domain', 'Switch Stack')) {
            $attributeName = 'UniFi.' + ($attributeType -replace '[^A-Za-z0-9]', '') + 'Count'
            $controllerAttributes[$attributeName] = [string]$inventoryCounts[$attributeType]
        }
        if ($items.Count -gt 0) {
            $items[0].Attributes = $controllerAttributes
            $items[0] | Add-Member -MemberType NoteProperty -Name 'UniFiInventoryRows' -Value $inventoryRows.ToArray() -Force
            $items[0] | Add-Member -MemberType NoteProperty -Name 'UniFiAdoptedDevices' -Value $adoptedDevices.ToArray() -Force
            $items[0] | Add-Member -MemberType NoteProperty -Name 'UniFiMonitorLimitSites' -Value $monitorLimitSites.ToArray() -Force
        }

        Write-Host "UniFi discovery data collected: $($inventoryRows.Count) inventory rows, $($adoptedDevices.Count) adopted devices, $($items.Count) monitor plan items." -ForegroundColor Green
        Write-Host "  Health: $onlineDeviceCount online, $offlineDeviceCount offline, $($pendingDevices.Count) pending adoption, $firmwareUpdateCount firmware update(s) available." -ForegroundColor Gray

        return $items.ToArray()
    }
# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCC999DQGjuJvead
# YgBhY2xV1xA27gMx/kLWfaRHYIQbW6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBt
# EmMaApvfEOYc9E2HudrCFoWELX9zMKsjkx/4KubOPzANBgkqhkiG9w0BAQEFAASC
# AgCBHoNr8fvtCU3RgztQw6cZRa7KjLM+PPvT3d+YFalLwCbntYvq8FiIfiOrsWEX
# 2cwk0aN0QWwzMVn2/mC3Iej4OHS0XVn2F6uQ0HTFZXeBqoNRX72p6yaNdb49SwEJ
# M0H1tl+WvwvwMEVWzq6PVD+cHDhYAQU6wIWIySjf+C/M+6vo8D14BU4ApUz5UUUd
# wk10kO+ve4qzkG9SHDplKLWurW7sd1LLunhY9HtsULUVoTpgH97FiXH5LEY5Drzu
# qQJRrQiUdXf9PiEZemF4345Ty384WvtMDqrEvbd+8J4Pb9SkLE2iuf0bp4S4qpkr
# q7KC71RTbC5mjZD0YHrYNZmMVMD2nAB5seFP3zntL4cDknfH6c7aNxD7d2oOTeLY
# pcvMhUrxsLsdW/mhuBCz8ITureHMwvIU50COUBO1WSivczTIOz2Lpuyh0y/tF7oB
# AbYYvq2zSKHajY5IkI3+yVbJCs9JJgJApE66lyQxdjebpGaUuKHqH/hsFUpSGH5H
# yUP+UU4i48CLpO8SXs6RlYR5mDSgoWiVQK7fraEoSh3OpbN2gWOEaowhpBRSu4pO
# f9RwSdyqhbJqz3hOmNVf2ZX9xSMJ/41JZz/x00Ftf/sfza9QSBSOi4EL1LnQZo18
# qLUoc0wArQ7Jz30jQiMGyQv4SQSy6sYl7Z5aQ7lvjnPTPqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjIxODI5MzVaMC8GCSqGSIb3DQEJBDEiBCDot/wW4O5t
# 82EaFIltmg2UXq78VnpxoTSTdTuPAXXaqTANBgkqhkiG9w0BAQEFAASCAgBhSFqf
# c+GQW953Bb0wPskC7qFCajw7/YapSL9b2Q6kUmFBIfpOCxRPi65PbqXaET3E7KYl
# tT2mK+2QYv9NyEvQRCAdtHPofTH/YzZy41uHKxihRVpbtfVlM8sgM8RuNgch+LcB
# KIXuAZhfR2FroAr0aWZz7m7Pf3U25HpnDBmtW1tv7l5AsQ7gJkvzrfMfTx5qCysu
# GT0XL7IMfSjhLMQKgH6BNeqeR+Jvo5rttFOmbhv8v3QN0iBNPSAPKu8jD7WYPXne
# qZuKoC07nP2rZ4ekokggOgv1DAPvBJC33IN0IE5khKQuyEopKBGqg4zYkcnihQXR
# rcLsU4sOxY62msoRawBw6IFq++io1SXhLvDxo7YanDy1BnjnbpFcvLM4ng1mjEdK
# 5yPPX0tsdDZqwghgDuh3uvbj5l3r6UudyOizCZXZqGt5JsYvfqJcDx2LL1tFB3Gq
# id8Gvn659Qz9zI5Pf8IoaapdYvNRDhF/ndSYdiNGlNizVhyF1wxdQCziHBmPuP1E
# iTF/ek/n9DWkG234uIoky/HpsGqh6by+i8KsZb2FqW/G9WlcznGSDPaFQCz+eQHe
# 34WdjZE9AMDkzk5Y8kcratq1vUDi54dxq1Q7nC9IeXPh3YSlKXOlPNvUQGCgxSoR
# uLH126+5mJyiqNfUVrCsFY//Fa07vpNSgy+G7w==
# SIG # End signature block
