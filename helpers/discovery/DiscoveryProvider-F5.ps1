<#
.SYNOPSIS
    F5 BIG-IP discovery provider for infrastructure monitoring.

.DESCRIPTION
    Registers an F5 discovery provider that queries iControl REST API
    to discover virtual servers and pools, then builds
    a monitor plan. Works standalone or with WUG integration.

    Active Monitors (up/down):
      - Per-VS availability via /mgmt/tm/ltm/virtual/~<partition>~<vs>/stats
      - API endpoint reachability for system and pool endpoints

    Performance Monitors (stats over time):
      - VS current connections via REST API (JSONPath to extract numeric)
      - System CPU/memory if numeric values are available

    Prerequisites:
      1. F5 device exists in WUG
      2. REST API credential created + assigned: basic auth with F5 admin user
      3. Device attribute 'DiscoveryHelper.F5' = 'true'

    The F5 iControl REST API uses:
      - Basic auth (Authorization: Basic base64) or token auth
      - Base URL: https://<host>/mgmt/
      - VS stats: /mgmt/tm/ltm/virtual/stats
      - VS config: /mgmt/tm/ltm/virtual
      - Pool members: /mgmt/tm/ltm/pool/~<partition>~<pool>/members
      - System: /mgmt/tm/sys/global-settings, /mgmt/tm/sys/performance/all-stats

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

# ============================================================================
# F5 Discovery Provider
# ============================================================================

function Get-F5DiscoveryCollection {
    [CmdletBinding()]
    param([string]$Uri, [PSCredential]$Credential, [bool]$IgnoreCertificateErrors, [string]$PinnedCertificateSha256)

    $base = [uri]$Uri
    $next = $Uri
    $seen = @{}
    $results = [Collections.Generic.List[object]]::new()
    while ($next) {
        if ($seen.ContainsKey($next)) { throw "F5 collection pagination repeated '$next'." }
        $seen[$next] = $true
        $page = Invoke-DiscoveryRestApi -Uri $next -Credential $Credential -IgnoreCertificateErrors $IgnoreCertificateErrors -PinnedCertificateSha256 $PinnedCertificateSha256
        if (-not $page -or (-not $page.PSObject.Properties['items'] -and $page.kind -notmatch 'collectionstate$')) {
            throw "F5 collection '$next' did not return a collection."
        }
        foreach ($item in @($page.items)) { if ($null -ne $item) { $results.Add($item) } }
        $next = $null
        if ($page.nextLink) {
            $link = [uri]$page.nextLink
            if (-not $link.IsAbsoluteUri -or $link.Host -notin @('localhost', $base.Host) -or
                $link.AbsolutePath -ne $base.AbsolutePath) {
                throw 'F5 collection returned an invalid pagination link.'
            }
            $next = $base.GetLeftPart([UriPartial]::Authority) + $link.PathAndQuery
        }
    }
    return $results.ToArray()
}

function Get-F5AggregateMetricValue {
    param([Parameter(Mandatory)]$Response, [Parameter(Mandatory)][string]$Metric)

    if (-not $Response.entries) { throw 'F5 statistics have no entries.' }
    $entries = @($Response.entries.PSObject.Properties)
    if ($entries.Count -eq 0) { throw 'F5 statistics have no entries.' }
    $total = 0.0
    foreach ($entry in $entries) {
        $stats = $entry.Value.nestedStats.entries
        $field = if ($stats) { $stats.PSObject.Properties[$Metric] } else { $null }
        $value = if ($field) { $field.Value.value } else { $null }
        $number = 0.0
        if ($null -eq $value -or -not [double]::TryParse([string]$value, [Globalization.NumberStyles]::Float,
            [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -or
            [double]::IsNaN($number) -or [double]::IsInfinity($number)) {
            throw "F5 statistic '$Metric' is missing or non-numeric."
        }
        $total += $number
        if ([double]::IsInfinity($total)) { throw "F5 statistic '$Metric' overflowed." }
    }
    return $total
}

function Get-F5PoolHealthState {
    param([Parameter(Mandatory)]$Response)

    if (-not $Response.PSObject.Properties['entries'] -or -not $Response.entries) { throw 'F5 pool statistics have no entries.' }
    $entries = @($Response.entries.PSObject.Properties)
    if (-not $entries.Count) { throw 'F5 pool statistics have no entries.' }
    $healthy = $true
    foreach ($entry in $entries) {
        $nested = $entry.Value.nestedStats.entries
        $field = if ($nested) { $nested.PSObject.Properties['status.availabilityState'] } else { $null }
        $state = if ($field) { [string]$field.Value.description } else { '' }
        if ([string]::IsNullOrWhiteSpace($state)) { throw 'F5 pool availability is missing.' }
        if ($state -ne 'available') { $healthy = $false }
    }
    return $healthy
}

function Get-F5PoolHealthMonitorScript {
    param([Parameter(Mandatory)][string]$Url, [bool]$IgnoreCertErrors)
    $template = @'
$ErrorActionPreference = 'Stop'
function Get-F5PoolHealthState {
__HEALTH__
}
$response = $null
$reader = $null
try {
    $username = $Context.GetProperty('CredRestAPI:Username')
    $password = $Context.GetProperty('CredRestAPI:Password')
    if ([string]::IsNullOrWhiteSpace($username) -or [string]::IsNullOrEmpty($password)) { throw 'REST credential is unavailable.' }
    $request = [System.Net.HttpWebRequest]::Create('__URL__')
    $request.Method = 'GET'
    $request.Timeout = 10000
    $request.ReadWriteTimeout = 10000
    $request.AllowAutoRedirect = $false
    if (__IGNORE_CERT__) { $request.ServerCertificateValidationCallback = { $true } }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${username}:${password}"))
    $request.Headers[[System.Net.HttpRequestHeader]::Authorization] = 'Basic ' + $encoded
    $password = $null; $encoded = $null
    $response = $request.GetResponse()
    if ([int]$response.StatusCode -ge 300) { throw 'Unexpected HTTP status.' }
    $reader = [System.IO.StreamReader]::new($response.GetResponseStream())
    $data = $reader.ReadToEnd() | ConvertFrom-Json
    if (Get-F5PoolHealthState -Response $data) { $Context.SetResult(0, 'All F5 pools are available.') }
    else { $Context.SetResult(1, 'One or more F5 pools are unavailable.') }
}
catch {
    if ($_.Exception -is [System.Net.WebException] -and $_.Exception.Response) { $_.Exception.Response.Dispose() }
    $Context.SetResult(1, 'F5 pool health check failed.')
}
finally {
    if ($reader) { $reader.Dispose() }
    if ($response) { $response.Dispose() }
}
'@
    $health = (Get-Command Get-F5PoolHealthState -CommandType Function).Definition
    $template.Replace('__HEALTH__', $health).Replace('__URL__', $Url.Replace("'", "''")).Replace('__IGNORE_CERT__', $(if ($IgnoreCertErrors) { '$true' } else { '$false' }))
}

function Get-F5AggregateMonitorScript {
    param(
        [Parameter(Mandatory)][string]$Url,
        [Parameter(Mandatory)][ValidateSet('clientside.curConns', 'activeMemberCnt')][string]$Metric,
        [bool]$IgnoreCertErrors
    )
    $template = @'
$ErrorActionPreference = 'Stop'
function Get-F5AggregateMetricValue {
__AGGREGATE__
}
$response = $null
$reader = $null
try {
    $username = $Context.GetProperty('CredRestAPI:Username')
    $password = $Context.GetProperty('CredRestAPI:Password')
    if ([string]::IsNullOrWhiteSpace($username) -or [string]::IsNullOrEmpty($password)) { throw 'REST credential is unavailable.' }
    $request = [System.Net.HttpWebRequest]::Create('__URL__')
    $request.Method = 'GET'
    $request.Timeout = 10000
    $request.ReadWriteTimeout = 10000
    $request.AllowAutoRedirect = $false
    if (__IGNORE_CERT__) { $request.ServerCertificateValidationCallback = { $true } }
    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("${username}:${password}"))
    $request.Headers[[System.Net.HttpRequestHeader]::Authorization] = 'Basic ' + $encoded
    $password = $null; $encoded = $null
    $response = $request.GetResponse()
    if ([int]$response.StatusCode -ge 300) { throw 'Unexpected HTTP status.' }
    $reader = [System.IO.StreamReader]::new($response.GetResponseStream())
    $data = $reader.ReadToEnd() | ConvertFrom-Json
    $Context.SetValue((Get-F5AggregateMetricValue -Response $data -Metric '__METRIC__'))
}
catch {
    if ($_.Exception -is [System.Net.WebException] -and $_.Exception.Response) { $_.Exception.Response.Dispose() }
    throw 'F5 aggregate performance monitor failed.'
}
finally {
    if ($reader) { $reader.Dispose() }
    if ($response) { $response.Dispose() }
}
'@
    $aggregate = (Get-Command Get-F5AggregateMetricValue -CommandType Function).Definition
    $template.Replace('__AGGREGATE__', $aggregate).Replace('__URL__', $Url.Replace("'", "''")).Replace('__METRIC__', $Metric).Replace('__IGNORE_CERT__', $(if ($IgnoreCertErrors) { '$true' } else { '$false' }))
}

Register-DiscoveryProvider -Name 'F5' `
    -MatchAttribute 'DiscoveryHelper.F5' `
    -AuthType 'BasicAuth' `
    -DefaultPort 443 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $true `
    -DiscoverScript {
        param($ctx)
        <#
            $ctx keys:
              DeviceId, DeviceName, DeviceIP, BaseUri, Port, Protocol,
              ProviderName, AttributeValue, ExistingMonitors, IgnoreCertErrors
        #>
        $items = @()
        $baseUri = $ctx.BaseUri
        $deviceId = $ctx.DeviceId
        $deviceName = $ctx.DeviceName
        $ignoreCert = if ($ctx.IgnoreCertErrors) { '1' } else { '0' }

        # --- Attributes to set on the device ---
        $deviceAttrs = @{}
        $credential = if ($ctx.Credential) { $ctx.Credential.PSCredential } else { $null }
        if (-not ($credential -is [PSCredential])) { throw 'F5 discovery requires a PSCredential.' }
        $virtualServers = @(Get-F5DiscoveryCollection -Uri "$baseUri/mgmt/tm/ltm/virtual" -Credential $credential -IgnoreCertificateErrors ([bool]$ctx.IgnoreCertErrors) -PinnedCertificateSha256 ([string]$ctx.PinnedCertificateSha256))
        $pools = @(Get-F5DiscoveryCollection -Uri "$baseUri/mgmt/tm/ltm/pool" -Credential $credential -IgnoreCertificateErrors ([bool]$ctx.IgnoreCertErrors) -PinnedCertificateSha256 ([string]$ctx.PinnedCertificateSha256))
        $deviceAttrs['F5.VirtualServerCount'] = $virtualServers.Count
        $deviceAttrs['F5.PoolCount'] = $pools.Count
        $deviceAttrs['F5.VirtualServers'] = (@($virtualServers | ForEach-Object { $_.fullPath }) -join ', ')
        $deviceAttrs['F5.Pools'] = (@($pools | ForEach-Object { $_.fullPath }) -join ', ')

        # ================================================================
        # 1. ACTIVE MONITORS — VS availability (REST API up/down)
        # ================================================================
        # Instead of polling the full /stats endpoint and parsing,
        # use HttpContent monitors to check the VS stats endpoint
        # and match on the availability state string.
        #
        # For each VS: GET /mgmt/tm/ltm/virtual/~<partition>~<vsName>/stats
        # Response contains: "status.availabilityState":{"description":"available"}
        # UP if response contains "available", DOWN otherwise.
        #
        # Alternative: REST API active monitor with ComparisonList for
        # HTTP status code checks (200 = VS exists and responds).

        # First, discover all virtual servers via the config endpoint
        $vsListUrl = "${baseUri}/mgmt/tm/ltm/virtual"

        $items += New-DiscoveredItem `
            -Name "F5 VS List [$deviceName]" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                  = $vsListUrl
                RestApiMethod               = 'GET'
                RestApiTimeoutMs            = 10000
                RestApiIgnoreCertErrors     = $ignoreCert
                RestApiUseAnonymous         = '0'
                RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'
                RestApiComparisonList       = '[]'
            } `
            -UniqueKey "F5:${deviceId}:active:vslist" `
            -DeviceId $deviceId `
            -Attributes @{ 'F5.MonitorType' = 'VS List Health' } `
            -Tags @('f5', 'active', 'vslist')

        # ================================================================
        # 2. ACTIVE MONITORS — Per-VS availability via HttpContent
        # ================================================================
        # For individual VS monitoring, we create HttpContent monitors
        # that check the VS-specific stats endpoint for "available"
        #
        # URL: /mgmt/tm/ltm/virtual/~<partition>~<vsName>/stats
        # Content match: "available" in the response body
        # This gives per-VS up/down visibility natively in WUG.

        # Note: We build these from the AttributeValue which can contain
        # a comma-separated partition list, or we discover from the VS
        # list endpoint response.  For now, we use a known-partition
        # approach or rely on the full VS list endpoint.
        #
        # Since WUG REST API monitors can only check HTTP status codes
        # or response body, we use the VS list endpoint as the health
        # check and per-VS stats endpoints as individual monitors.

        # ================================================================
        # 3. PERFORMANCE MONITORS — VS connection stats
        # ================================================================
        # Track current connections per VS over time via REST API perf monitor
        # GET /mgmt/tm/ltm/virtual/stats returns JSON with connection metrics
        # JSONPath: $.entries.*.nestedStats.entries.clientside.curConns.value

        # Global VS stats endpoint — tracks overall load balancer health
        $vsStatsUrl = "${baseUri}/mgmt/tm/ltm/virtual/stats"

        # System-level perf monitor: total current connections across all VS
        $items += New-DiscoveredItem `
            -Name "F5 Total VS Connections [$deviceName]" `
            -ItemType 'PerformanceMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                = $vsStatsUrl
                RestApiJsonPath           = '$.entries..nestedStats.entries.["clientside.curConns"].value'
                RestApiHttpMethod         = 'GET'
                RestApiHttpTimeoutMs      = 10000
                RestApiIgnoreCertErrors   = $ignoreCert
                RestApiUseAnonymousAccess = '0'
            } `
            -UniqueKey "F5:${deviceId}:perf:totalconns" `
            -DeviceId $deviceId `
            -Tags @('f5', 'performance', 'connections')

        # ================================================================
        # 4. PERFORMANCE MONITORS — System resources
        # ================================================================
        # CPU and memory utilization via /mgmt/tm/sys/performance/all-stats

        $sysPerfUrl = "${baseUri}/mgmt/tm/sys/performance/all-stats"

        $items += New-DiscoveredItem `
            -Name "F5 System CPU [$deviceName]" `
            -ItemType 'PerformanceMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                = $sysPerfUrl
                RestApiJsonPath           = "$.entries['https://localhost/mgmt/tm/sys/performance/all-stats/System CPU Usage'].nestedStats.entries.Current.description"
                RestApiHttpMethod         = 'GET'
                RestApiHttpTimeoutMs      = 10000
                RestApiIgnoreCertErrors   = $ignoreCert
                RestApiUseAnonymousAccess = '0'
            } `
            -UniqueKey "F5:${deviceId}:perf:syscpu" `
            -DeviceId $deviceId `
            -Attributes @{ 'F5.MonitorType' = 'System CPU' } `
            -Tags @('f5', 'performance', 'cpu')

        $items += New-DiscoveredItem `
            -Name "F5 System Memory [$deviceName]" `
            -ItemType 'PerformanceMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                = $sysPerfUrl
                RestApiJsonPath           = "$.entries['https://localhost/mgmt/tm/sys/performance/all-stats/Memory Used'].nestedStats.entries.Current.description"
                RestApiHttpMethod         = 'GET'
                RestApiHttpTimeoutMs      = 10000
                RestApiIgnoreCertErrors   = $ignoreCert
                RestApiUseAnonymousAccess = '0'
            } `
            -UniqueKey "F5:${deviceId}:perf:sysmem" `
            -DeviceId $deviceId `
            -Attributes @{ 'F5.MonitorType' = 'System Memory' } `
            -Tags @('f5', 'performance', 'memory')

        # ================================================================
        # 5. ACTIVE MONITORS — Pool member TcpIp reachability
        # ================================================================
        # For each pool member with an IP:Port, create a native TcpIp
        # active monitor. This is complementary to the F5 status —
        # it tells WUG if the real server is reachable regardless of
        # what the F5 thinks.

        # Note: For pool member discovery at the individual IP:Port level,
        # extend this provider to enumerate
        # /mgmt/tm/ltm/pool?expandSubcollections=true and emit TcpIp items
        # for each pool member's IP:Port. This provider creates top-level
        # active/perf monitors on the F5 device itself.

        # ================================================================
        # 6. DEVICE ATTRIBUTES — F5 metadata
        # ================================================================
        # Set useful attributes on the WUG device for dashboards/reports

        $deviceAttrs['DiscoveryHelper.F5.LastRun'] = (Get-Date).ToUniversalTime().ToString('o')
        foreach ($key in $deviceAttrs.Keys) { $items[0].Attributes[$key] = $deviceAttrs[$key] }

        # Add a system info health check
        $sysInfoUrl = "${baseUri}/mgmt/tm/sys/global-settings"

        $items += New-DiscoveredItem `
            -Name "F5 System Info [$deviceName]" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                  = $sysInfoUrl
                RestApiMethod               = 'GET'
                RestApiTimeoutMs            = 10000
                RestApiIgnoreCertErrors     = $ignoreCert
                RestApiUseAnonymous         = '0'
                RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'
                RestApiComparisonList       = '[]'
            } `
            -UniqueKey "F5:${deviceId}:active:sysinfo" `
            -DeviceId $deviceId `
            -Attributes $deviceAttrs `
            -Tags @('f5', 'active', 'system')

        # ================================================================
        # 7. ACTIVE MONITORS — Pool health endpoint
        # ================================================================
        $poolStatsUrl = "${baseUri}/mgmt/tm/ltm/pool/stats"

        $items += New-DiscoveredItem `
            -Name "F5 Pool Availability [$deviceName] [PowerShell]" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                  = $poolStatsUrl
                RestApiMethod               = 'GET'
                RestApiTimeoutMs            = 10000
                RestApiIgnoreCertErrors     = $ignoreCert
                RestApiUseAnonymous         = '0'
                RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'
                RestApiComparisonList       = '[]'
            } `
            -UniqueKey "F5:${deviceId}:active:poolhealth" `
            -DeviceId $deviceId `
            -Tags @('f5', 'active', 'pool')

        # ================================================================
        # 8. PERFORMANCE MONITORS — Pool active member counts
        # ================================================================
        $items += New-DiscoveredItem `
            -Name "F5 Pool Active Members [$deviceName]" `
            -ItemType 'PerformanceMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                = $poolStatsUrl
                RestApiJsonPath           = '$.entries..nestedStats.entries.activeMemberCnt.value'
                RestApiHttpMethod         = 'GET'
                RestApiHttpTimeoutMs      = 10000
                RestApiIgnoreCertErrors   = $ignoreCert
                RestApiUseAnonymousAccess = '0'
            } `
            -UniqueKey "F5:${deviceId}:perf:poolmembers" `
            -DeviceId $deviceId `
            -Tags @('f5', 'performance', 'pool')

        $validated = [Collections.Generic.List[object]]::new()
        $responses = @{}
        foreach ($item in $items) {
            $url = [string]$item.MonitorParams.RestApiUrl
            if (-not $responses.ContainsKey($url)) {
                try {
                    $responses[$url] = Invoke-DiscoveryRestApi -Uri $url -Credential $credential -IgnoreCertificateErrors ([bool]$ctx.IgnoreCertErrors) -PinnedCertificateSha256 ([string]$ctx.PinnedCertificateSha256)
                }
                catch {
                    Write-Warning "F5 endpoint '$url' could not be validated: $($_.Exception.Message)"
                    $responses[$url] = $null
                }
            }
            $response = $responses[$url]
            if (-not $response) { continue }
            if ($item.UniqueKey -eq "F5:${deviceId}:active:poolhealth") {
                try { $null = Get-F5PoolHealthState -Response $response }
                catch {
                    Write-Warning "F5 pool health could not be validated: $($_.Exception.Message)"
                    continue
                }
                $item.MonitorType = 'PowerShell'
                $item.MonitorParams = @{
                    PowerShellScriptText = Get-F5PoolHealthMonitorScript -Url $url -IgnoreCertErrors ([bool]$ctx.IgnoreCertErrors)
                    PowerShellScriptTimeout = 30
                    PowerShellScriptImpersonateFlag = '0'
                }
            }
            if ($item.ItemType -eq 'PerformanceMonitor') {
                $aggregateMetric = if ($item.Name -like 'F5 Total VS Connections *') { 'clientside.curConns' }
                    elseif ($item.Name -like 'F5 Pool Active Members *') { 'activeMemberCnt' }
                    else { $null }
                if ($aggregateMetric) {
                    try {
                        $null = Get-F5AggregateMetricValue -Response $response -Metric $aggregateMetric
                    }
                    catch {
                        Write-Warning "F5 aggregate metric '$($item.Name)' could not be validated: $($_.Exception.Message)"
                        continue
                    }
                    $item.MonitorType = 'PowerShell'
                    $item.Name += ' [PowerShell]'
                    $item.MonitorParams = @{
                        ScriptText = Get-F5AggregateMonitorScript -Url $url -Metric $aggregateMetric -IgnoreCertErrors ([bool]$ctx.IgnoreCertErrors)
                        ScriptTimeout = 30
                        ScriptImpersonateFlag = '0'
                    }
                    $validated.Add($item)
                    continue
                }
                $statName = if ($item.Name -like 'F5 System CPU *') { 'System CPU Usage' }
                    elseif ($item.Name -like 'F5 System Memory *') { 'Memory Used' }
                    else { $null }
                if (-not $statName) {
                    Write-Warning "F5 metric '$($item.Name)' uses an aggregate JSON path that cannot be validated; skipping it."
                    continue
                }
                $entryKey = "https://localhost/mgmt/tm/sys/performance/all-stats/$statName"
                $entry = $response.entries.PSObject.Properties[$entryKey]
                $value = if ($entry) { $entry.Value.nestedStats.entries.Current.description } else { $null }
                $number = 0.0
                if ($null -eq $value -or -not [double]::TryParse([string]$value, [Globalization.NumberStyles]::Float,
                    [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -or
                    [double]::IsNaN($number) -or [double]::IsInfinity($number)) {
                    Write-Warning "F5 metric '$($item.Name)' did not return a numeric sample; skipping it."
                    continue
                }
            }
            $validated.Add($item)
        }

        foreach ($server in $virtualServers) {
            $fullPath = [string]$server.fullPath
            if (-not $fullPath -or -not $fullPath.StartsWith('/')) {
                Write-Warning 'F5 virtual server has no fullPath; skipping it.'
                continue
            }
            $segments = @($fullPath.Trim('/').Split('/') | ForEach-Object { [uri]::EscapeDataString($_) })
            $resourcePath = '~' + ($segments -join '~')
            $statsUrl = "$baseUri/mgmt/tm/ltm/virtual/$resourcePath/stats"
            try {
                $statsResponse = Invoke-DiscoveryRestApi -Uri $statsUrl -Credential $credential -IgnoreCertificateErrors ([bool]$ctx.IgnoreCertErrors) -PinnedCertificateSha256 ([string]$ctx.PinnedCertificateSha256)
                $entries = @($statsResponse.entries.PSObject.Properties)
                if ($entries.Count -ne 1) { throw 'Expected one virtual-server statistics entry.' }
                $stats = $entries[0].Value.nestedStats.entries
                $state = $stats.'status.availabilityState'.description
                if (-not $state) { throw 'Availability state is missing.' }
                $escapedKey = $entries[0].Name.Replace('\', '\\').Replace("'", "\'")
                $basePath = "['entries']['$escapedKey']['nestedStats']['entries']"
                $comparison = ConvertTo-Json -InputObject @(@{
                    JsonPathQuery = "$basePath['status.availabilityState']['description']"
                    AttributeType = 1; ComparisonType = 3; CompareValue = 'available'
                }) -Compress
                $validated.Add((New-DiscoveredItem -Name "F5 VS Availability $fullPath [$deviceName]" `
                    -ItemType 'ActiveMonitor' -MonitorType 'RestApi' -DeviceId $deviceId `
                    -UniqueKey "F5:${deviceId}:virtual:${fullPath}:availability" -Tags @('f5', 'virtual', 'active') `
                    -MonitorParams @{ RestApiUrl = $statsUrl; RestApiMethod = 'GET'; RestApiTimeoutMs = 10000
                        RestApiIgnoreCertErrors = $ignoreCert; RestApiUseAnonymous = '0'
                        RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'; RestApiComparisonList = $comparison }))
                $value = $stats.'clientside.curConns'.value
                $number = 0.0
                if ($null -ne $value -and [double]::TryParse([string]$value, [Globalization.NumberStyles]::Float,
                    [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -and
                    -not [double]::IsNaN($number) -and -not [double]::IsInfinity($number)) {
                    $validated.Add((New-DiscoveredItem -Name "F5 VS Connections $fullPath [$deviceName]" `
                        -ItemType 'PerformanceMonitor' -MonitorType 'RestApi' -DeviceId $deviceId `
                        -UniqueKey "F5:${deviceId}:virtual:${fullPath}:connections" -Tags @('f5', 'virtual', 'performance') `
                        -MonitorParams @{ RestApiUrl = $statsUrl; RestApiJsonPath = ('$' + $basePath + "['clientside.curConns']['value']")
                            RestApiHttpMethod = 'GET'; RestApiHttpTimeoutMs = 10000
                            RestApiIgnoreCertErrors = $ignoreCert; RestApiUseAnonymousAccess = '0' }))
                }
                else { Write-Warning "F5 virtual server '$fullPath' has no numeric connection sample." }
            }
            catch { Write-Warning "F5 virtual server '$fullPath' could not be validated: $($_.Exception.Message)" }
        }
        return $validated.ToArray()
    }

# ============================================================================
# F5 Discovery Dashboard Export
# ============================================================================
function Export-F5DiscoveryDashboardHtml {
    <#
    .SYNOPSIS
        Generates an F5 discovery dashboard HTML from plan data.
    .PARAMETER DashboardData
        Array of PSCustomObject rows (Device, IP, Monitor, Type, Status).
    .PARAMETER OutputPath
        File path for the generated HTML.
    .PARAMETER ReportTitle
        Dashboard title. Default: 'F5 BIG-IP Discovery Dashboard'.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$DashboardData,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$ReportTitle = 'F5 BIG-IP Discovery Dashboard'
    )

    # Prefer the dynamic dashboard generator (auto cards, search, export)
    $dynDashPath = Join-Path (Split-Path $PSScriptRoot -Parent) 'reports\Export-DynamicDashboardHtml.ps1'
    if (-not (Get-Command -Name 'Export-DynamicDashboardHtml' -ErrorAction SilentlyContinue)) {
        if (Test-Path $dynDashPath) { . $dynDashPath }
    }

    if (Get-Command -Name 'Export-DynamicDashboardHtml' -ErrorAction SilentlyContinue) {
        Export-DynamicDashboardHtml -Data $DashboardData `
            -OutputPath $OutputPath `
            -ReportTitle $ReportTitle `
            -CardField 'Device','Type' `
            -StatusField 'Status'
    }
    elseif (Get-Command -Name 'Export-F5DashboardHtml' -ErrorAction SilentlyContinue) {
        # Fallback to the F5Helpers template-based dashboard
        Export-F5DashboardHtml -DashboardData $DashboardData `
            -OutputPath $OutputPath `
            -ReportTitle $ReportTitle
    }
    else {
        Write-Error "No dashboard generator available."
    }
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBypJgqPxPD4GXs
# jy6s2HRyGde2yivqJ00zYO/uhvTMgKCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBj
# 8MCTscoHM3FMgX8ePEieTEGKgx0lTMt48neFPljDcjANBgkqhkiG9w0BAQEFAASC
# AgAekWoz4LuqUaGOkggAduuxM/w6gvTJLdoE1pK6Jwvz7kykVMJZOazFIfmWnrk+
# STQd6a+FkSuayKEeQrWRkWiP+pubPbTMTZWgpbYAvHGk9Uk1+1NRtX3McXRNyoEN
# KewtYrsVE4uL3vf7uqBKykz2c264TXVNDk/CJQEIXmpwLxEBz4nCcadfuyA5nyFu
# DgBfTHXFNxnatesy5ecrNPGQTri5ZRn5/Kl9F7T39N5fa00w+fjiyRqp/xKaojCx
# KyyIUCsBLUZ46Z8ydNTn6nE7mAy5NwTe0tFFMcO0XFFZ5yoGAOsq+HHIM5LL1f1N
# bCXhpQSNg7BBbtGhXZ3GkMthcDPwU4IV2LezcqXfD0hfBzDP7W6HbmIYeu/VRaMD
# Vs8ceBFBoznOfZ/pbiylmbMcw5BPFmbgHRrTlLRrjIR7Pj+cnSsb7jr8N7N9VaM5
# 6CU16i/Y5PxpbQgF9e5mcdyuUIwq2YeKOTkGkmguXl8EBCn1PsnOy///hn9Stzh6
# m6VBNs5K107jKa1UOle1UjJOR0VQiNU/4CuYlLUeH4U4qmLiE6lgwFMK6UJlIQsG
# Jf5fh7MZdAnEBo2a6nYdhOpmbCBKDHDAfyQv0sIMUwFsK2jmL8+Mu18z1b2hApxn
# jcGLQc3Bo3ZoDqUd9++Ji0ZINmAvNn6SrU57Irx+pe1pvaGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjIxNDQyMDVaMC8GCSqGSIb3DQEJBDEiBCAai1nSxTgG
# EaPuS2yv26fzjE6xoCBtq/x2/xTRFD3KxDANBgkqhkiG9w0BAQEFAASCAgCet2LV
# lvV+GSvS1J9rWEpSCyWeY4zX7bei05iby7fOhbG6mFjbunDcsDU+XFQxD8k65AbC
# MJRHURZRrAcRAe/YYyW120zD105n6HrwvNTet4qHBqqAStoh7fQNoOJEx6ciMsrp
# 90B/P/xBIipbFKPMsHwCHyullutxTBtvTGGrKJ/4J4KpmDogPk9lm/PX48eU+3KH
# gnyGl4o8ir26ULFb1lNqOALoeLDz0w2KpIa9LirpKhVEPJvt2WwqnpReFtiOhDu0
# sSoQB5uniuzeXauKQEQH03g3zro8ZJYmQMzYX8/V89qEsWAk1jmMU4iIU2ba0YwG
# ZiOVeDi2DrAe8IGVjKkVStsmt3LODBrOYFAqn3gyGkOs+Wn3wCQqQZFGjjZCGhMQ
# iwuBwlUWJSbmBIvqDqzFAfSXalnQ07pFCRioK3ue9iM+lNFLA1wpDvNDoKzH+Y9N
# 0OQH0l/ZEXOg2YFCsOL2n0sZWw8QViXrCvEBA63ukhKOwqhP+UaNVbVDTBOJ4FQM
# 2c+I0tIoUvp07bbeTbPLRC9GrCk++EfVzkFhGVRBwzIt88R1exkobUYsImFGYcLQ
# /i6KhhHYqvUi3kIx0F5blZ/Ld4JS+9s8mja7ms3nIaazYywd0LayjbTIVO1nLT7Q
# OuWy/7RCbpNDkQr6prN6YtC8qmONxGvzzrvfRg==
# SIG # End signature block
