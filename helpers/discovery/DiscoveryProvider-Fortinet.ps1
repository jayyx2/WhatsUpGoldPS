<#
.SYNOPSIS
    Fortinet FortiGate discovery provider for infrastructure monitoring.

.DESCRIPTION
    Registers a Fortinet discovery provider that queries FortiOS REST API
    to discover system status, resources, interfaces, VPN tunnels, and
    available API endpoints, then builds a monitor plan.
    Works standalone or with WUG integration.

    Active Monitors (up/down):
      - System status via /api/v2/monitor/system/status
      - HA, license, and VPN API endpoint reachability
      - SD-WAN health-check link status
      - Optional explicitly required VPN tunnels, HA member presence, and
        license status values

    Performance Monitors (stats over time):
      - CPU utilization via /api/v2/monitor/system/resource/usage
      - Memory utilization via resource/usage
      - Active session count via resource/usage
      - Session setup rate via resource/usage
      - Disk utilization via resource/usage

    Authentication:
      FortiGate uses API tokens (bearer tokens). The token is stored
      securely in the DPAPI vault for live discovery and in the WUG
      credential store for ongoing monitoring. PowerShell monitors read
      the device REST credential at poll time; monitor definitions do not
      contain the token.

    Prerequisites:
      1. FortiGate device exists in WUG (or will be created)
      2. FortiGate admin with REST API token generated
      3. Device attribute 'DiscoveryHelper.Fortinet' = 'true'
      4. REST API credential assigned to device (token as password)

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Requires: DiscoveryHelpers.ps1 loaded first
    Encoding: UTF-8 with BOM

    FortiGate API Token Security:
    - The API token is stored in the DPAPI vault (encrypted) for discovery.
    - In WUG, the token is stored in the WUG credential store (not in
      device attributes or monitor params).
    - The token should be scoped to read-only API access on the FortiGate.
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
# Fortinet Discovery Provider
# ============================================================================

function Get-FortinetSdwanHealth {
    param([Parameter(Mandatory)]$Response)
    if (-not $Response -or $Response.status -ne 'success' -or -not $Response.results) {
        throw 'SD-WAN response has no successful results.'
    }
    $count = 0
    $healthy = $true
    foreach ($check in $Response.results.PSObject.Properties) {
        foreach ($member in $check.Value.PSObject.Properties) {
            $interfaces = @($member.Value)
            if ($member.Value.PSObject.Properties['child_intfs'] -and $member.Value.child_intfs) {
                $interfaces += @($member.Value.child_intfs.PSObject.Properties | ForEach-Object { $_.Value })
            }
            foreach ($interface in $interfaces) {
                if (-not $interface.PSObject.Properties['status'] -or -not $interface.status) { throw 'SD-WAN interface status is missing.' }
                $count++
                if ($interface.status -ne 'up') { $healthy = $false }
            }
        }
    }
    if (-not $count) { throw 'SD-WAN response has no interfaces.' }
    return $healthy
}

function Get-FortinetRequiredResourceHealth {
    param(
        [Parameter(Mandatory)]$Response,
        [Parameter(Mandatory)][ValidateSet('Vpn', 'Ha', 'License')][string]$Kind,
        [Parameter(Mandatory)][string]$Name,
        [string]$ExpectedStatus
    )
    if (-not $Response -or $Response.status -ne 'success' -or
        -not $Response.PSObject.Properties['results'] -or $null -eq $Response.results) {
        throw 'Fortinet response has no successful results.'
    }
    if ($Kind -eq 'License') {
        $entry = $Response.results
        foreach ($part in ($Name -split '\.')) {
            if (-not $entry -or -not $entry.PSObject.Properties[$part]) { return $false }
            $entry = $entry.PSObject.Properties[$part].Value
        }
        if (-not $entry -or -not $entry.PSObject.Properties['status'] -or -not $entry.status) {
            throw "License '$Name' has no status."
        }
        return ([string]$entry.status -eq $ExpectedStatus)
    }
    if ($Response.results -isnot [array]) { throw "$Kind results must be an array." }
    $property = if ($Kind -eq 'Vpn') { 'name' } else { 'hostname' }
    $found = $false
    foreach ($entry in $Response.results) {
        if (-not $entry -or -not $entry.PSObject.Properties[$property] -or -not $entry.$property) {
            throw "$Kind result has no $property."
        }
        if ([string]$entry.$property -eq $Name) { $found = $true }
    }
    return $found
}

function Get-FortinetMonitorScript {
    param(
        [Parameter(Mandatory)][string]$Url,
        [ValidateSet('', 'cpu', 'mem', 'session', 'setuprate', 'disk')][string]$Metric = '',
        [ValidateSet('', 'Sdwan', 'Vpn', 'Ha', 'License')][string]$HealthCheck = '',
        [string]$RequiredName,
        [string]$ExpectedStatus,
        [bool]$IgnoreCertErrors = $false
    )

    $scriptText = @'
$ErrorActionPreference = 'Stop'
__HEALTH_FUNCTION__
$response = $null
$reader = $null
try {
    $token = $Context.GetProperty('CredRestAPI:Password')
    if ([string]::IsNullOrWhiteSpace($token)) { throw 'REST credential is unavailable.' }
    $request = [System.Net.HttpWebRequest]::Create('__URL__')
    $request.Method = 'GET'
    $request.Timeout = 10000
    $request.ReadWriteTimeout = 10000
    $request.AllowAutoRedirect = $false
    if (__IGNORE_CERT__) { $request.ServerCertificateValidationCallback = { $true } }
    $request.Headers[[System.Net.HttpRequestHeader]::Authorization] = 'Bearer ' + $token
    $token = $null
    $response = $request.GetResponse()
    if ([int]$response.StatusCode -ge 300) { throw 'Unexpected HTTP status.' }
__RESULT__
}
catch {
    if ($_.Exception -is [System.Net.WebException] -and $_.Exception.Response) { $_.Exception.Response.Dispose() }
__FAILURE__
}
finally {
    if ($reader) { $reader.Dispose() }
    if ($response) { $response.Dispose() }
}
'@
    if ($Metric) {
        $result = @'
    $reader = [System.IO.StreamReader]::new($response.GetResponseStream())
    $data = $reader.ReadToEnd() | ConvertFrom-Json
    if ($data.status -and $data.status -ne 'success') { throw 'Fortinet API returned an unsuccessful status.' }
    $samples = @($data.results.__METRIC__)
    $value = if ($samples.Count -gt 0) { $samples[0].current } else { $null }
    $number = 0.0
    if ($null -eq $value -or -not [double]::TryParse([string]$value, [Globalization.NumberStyles]::Float,
        [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -or
        [double]::IsNaN($number) -or [double]::IsInfinity($number)) { throw 'Metric is not numeric.' }
    $Context.SetValue($number)
'@.Replace('__METRIC__', $Metric)
        $failure = "    throw 'Fortinet performance monitor failed.'"
    }
    elseif ($HealthCheck -eq 'Sdwan') {
        $result = @'
    $reader = [System.IO.StreamReader]::new($response.GetResponseStream())
    $data = $reader.ReadToEnd() | ConvertFrom-Json
    if (Get-FortinetSdwanHealth -Response $data) { $Context.SetResult(0, 'All SD-WAN health-check links are up.') }
    else { $Context.SetResult(1, 'One or more SD-WAN health-check links are down.') }
'@
        $failure = "    `$Context.SetResult(1, 'Fortinet SD-WAN health check failed.')"
    }
    elseif ($HealthCheck -in @('Vpn', 'Ha', 'License')) {
        $result = @'
    $reader = [System.IO.StreamReader]::new($response.GetResponseStream())
    $data = $reader.ReadToEnd() | ConvertFrom-Json
    if (Get-FortinetRequiredResourceHealth -Response $data -Kind '__KIND__' -Name '__NAME__' -ExpectedStatus '__STATUS__') {
        $Context.SetResult(0, 'Required Fortinet resource is present and matches the expected state.')
    }
    else { $Context.SetResult(1, 'Required Fortinet resource is missing or not in the expected state.') }
'@.Replace('__KIND__', $HealthCheck).Replace('__STATUS__', $ExpectedStatus.Replace("'", "''")).Replace('__NAME__', $RequiredName.Replace("'", "''"))
        $failure = "    `$Context.SetResult(1, 'Fortinet required resource check failed.')"
    }
    else {
        $result = @'
    $reader = [System.IO.StreamReader]::new($response.GetResponseStream())
    $data = $reader.ReadToEnd() | ConvertFrom-Json
    if ($data.status -ne 'success' -or -not $data.PSObject.Properties['results']) { throw 'Invalid Fortinet response.' }
    $Context.SetResult(0, 'Fortinet API endpoint responded.')
'@
        $failure = "    `$Context.SetResult(1, 'Fortinet API request failed.')"
    }
    $healthFunction = if ($HealthCheck -eq 'Sdwan') {
        "function Get-FortinetSdwanHealth {`n$((Get-Command Get-FortinetSdwanHealth -CommandType Function).Definition)`n}"
    } elseif ($HealthCheck -in @('Vpn', 'Ha', 'License')) {
        "function Get-FortinetRequiredResourceHealth {`n$((Get-Command Get-FortinetRequiredResourceHealth -CommandType Function).Definition)`n}"
    } else { '' }
    $scriptText.Replace('__HEALTH_FUNCTION__', $healthFunction).Replace('__URL__', $Url.Replace("'", "''")).Replace('__IGNORE_CERT__', $(if ($IgnoreCertErrors) { '$true' } else { '$false' })).Replace('__RESULT__', $result).Replace('__FAILURE__', $failure)
}

Register-DiscoveryProvider -Name 'Fortinet' `
    -MatchAttribute 'DiscoveryHelper.Fortinet' `
    -AuthType 'BearerToken' `
    -DefaultPort 443 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $true `
    -DiscoverScript {
        param($ctx)

        $items = @()
        $baseUri = $ctx.BaseUri
        $deviceId = $ctx.DeviceId
        $deviceName = $ctx.DeviceName
        $ignoreCert = if ($ctx.IgnoreCertErrors) { '1' } else { '0' }
        $attrValue = $ctx.AttributeValue

        # ================================================================
        # Auth: resolve token for live API calls (in-memory only)
        # ================================================================
        # Token is from $ctx.Credential.ApiToken (preferred) or legacy
        # $ctx.AttributeValue (backward compat). Never stored in monitors.
        $tokenValue = $null
        if ($ctx.Credential -and $ctx.Credential.ApiToken) {
            $tokenValue = $ctx.Credential.ApiToken
        }
        elseif ($attrValue -and $attrValue -ne 'true' -and $attrValue.Length -gt 10) {
            $tokenValue = $attrValue
        }
        if (-not $tokenValue) { throw 'Fortinet discovery requires an API token.' }
        $statusUrl = "${baseUri}/api/v2/monitor/system/status"
        $statusResponse = Invoke-DiscoveryRestApi -Uri $statusUrl -BearerToken $tokenValue -IgnoreCertificateErrors ([bool]$ctx.IgnoreCertErrors)
        if (-not $statusResponse -or -not $statusResponse.results -or
            ($statusResponse.status -and $statusResponse.status -ne 'success')) {
            throw 'Fortinet system status did not return a successful results object.'
        }
        $responses = @{ $statusUrl = $statusResponse }
        $inventory = @{}
        foreach ($source in @(
            @{ Name = 'Interfaces'; Url = "${baseUri}/api/v2/monitor/system/interface?include_vlan=true&include_aggregate=true" }
            @{ Name = 'VPN'; Url = "${baseUri}/api/v2/monitor/vpn/ipsec" }
        )) {
            try {
                $response = Invoke-DiscoveryRestApi -Uri $source.Url -BearerToken $tokenValue -IgnoreCertificateErrors ([bool]$ctx.IgnoreCertErrors)
                if (-not $response -or -not $response.PSObject.Properties['results'] -or
                    ($response.status -and $response.status -ne 'success')) { throw 'The API did not return successful results.' }
                $responses[$source.Url] = $response
                if ($source.Name -eq 'Interfaces') {
                    $names = @($response.results.PSObject.Properties | ForEach-Object { $_.Name })
                }
                else {
                    $names = @($response.results | Where-Object { $_.name } | ForEach-Object { [string]$_.name })
                }
                $inventory["Fortinet.$($source.Name)"] = $names -join ', '
                $inventory["Fortinet.$($source.Name)Count"] = $names.Count
            }
            catch { Write-Warning "Fortinet $($source.Name) inventory could not be collected: $($_.Exception.Message)" }
        }

        # ================================================================
        # Temporary REST-shaped items carry endpoints and JSON paths for
        # discovery validation. Validated items are converted to PowerShell
        # monitors below, before they are returned or synchronized.
        # ================================================================
        # ================================================================
        # 1. ACTIVE MONITOR — System Status (overall health check)
        # ================================================================
        $statusUrl = "${baseUri}/api/v2/monitor/system/status"

        $items += New-DiscoveredItem `
            -Name "FortiGate System Status [$deviceName]" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                  = $statusUrl
                RestApiMethod               = 'GET'
                RestApiTimeoutMs            = 10000
                RestApiIgnoreCertErrors     = $ignoreCert
                RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'
                RestApiComparisonList       = '[]'
            } `
            -UniqueKey "Fortinet:${deviceId}:active:sysstatus" `
            -DeviceId $deviceId `
            -Attributes @{
                'Fortinet.MonitorType' = 'System Status'
                'DiscoveryHelper.Fortinet.LastRun' = (Get-Date).ToUniversalTime().ToString('o')
            } `
            -Tags @('fortinet', 'active', 'system')

        # ================================================================
        # 2. ACTIVE MONITOR — License Status
        # ================================================================
        $licenseUrl = "${baseUri}/api/v2/monitor/license/status"

        $items += New-DiscoveredItem `
            -Name "FortiGate License API Reachability [$deviceName]" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                  = $licenseUrl
                RestApiMethod               = 'GET'
                RestApiTimeoutMs            = 10000
                RestApiIgnoreCertErrors     = $ignoreCert
                RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'
                RestApiComparisonList       = '[]'
            } `
            -UniqueKey "Fortinet:${deviceId}:active:license" `
            -DeviceId $deviceId `
            -Tags @('fortinet', 'active', 'license')

        # ================================================================
        # 3. ACTIVE MONITOR — HA Peer Health
        # ================================================================
        $haUrl = "${baseUri}/api/v2/monitor/system/ha-peer"

        $items += New-DiscoveredItem `
            -Name "FortiGate HA API Reachability [$deviceName]" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                  = $haUrl
                RestApiMethod               = 'GET'
                RestApiTimeoutMs            = 10000
                RestApiIgnoreCertErrors     = $ignoreCert
                RestApiDownIfResponseCodeIsIn = '[400,401,403,500,502,503]'
                RestApiComparisonList       = '[]'
            } `
            -UniqueKey "Fortinet:${deviceId}:active:ha" `
            -DeviceId $deviceId `
            -Tags @('fortinet', 'active', 'ha')

        # ================================================================
        # 4. ACTIVE MONITOR — VPN Tunnel Status
        # ================================================================
        $vpnUrl = "${baseUri}/api/v2/monitor/vpn/ipsec"

        $items += New-DiscoveredItem `
            -Name "FortiGate VPN API Reachability [$deviceName]" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                  = $vpnUrl
                RestApiMethod               = 'GET'
                RestApiTimeoutMs            = 10000
                RestApiIgnoreCertErrors     = $ignoreCert
                RestApiDownIfResponseCodeIsIn = '[400,401,403,500,502,503]'
                RestApiComparisonList       = '[]'
            } `
            -UniqueKey "Fortinet:${deviceId}:active:vpn" `
            -DeviceId $deviceId `
            -Tags @('fortinet', 'active', 'vpn')

        # ================================================================
        # 5. PERFORMANCE MONITOR — CPU Utilization
        # ================================================================
        $resourceUrl = "${baseUri}/api/v2/monitor/system/resource/usage?interval=1-min"

        $items += New-DiscoveredItem `
            -Name "FortiGate CPU [$deviceName]" `
            -ItemType 'PerformanceMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                = $resourceUrl
                RestApiJsonPath           = '$.results.cpu[0].current'
                RestApiHttpMethod         = 'GET'
                RestApiHttpTimeoutMs      = 10000
                RestApiIgnoreCertErrors   = $ignoreCert
            } `
            -UniqueKey "Fortinet:${deviceId}:perf:cpu" `
            -DeviceId $deviceId `
            -Tags @('fortinet', 'performance', 'cpu')

        # ================================================================
        # 6. PERFORMANCE MONITOR — Memory Utilization
        # ================================================================
        $items += New-DiscoveredItem `
            -Name "FortiGate Memory [$deviceName]" `
            -ItemType 'PerformanceMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                = $resourceUrl
                RestApiJsonPath           = '$.results.mem[0].current'
                RestApiHttpMethod         = 'GET'
                RestApiHttpTimeoutMs      = 10000
                RestApiIgnoreCertErrors   = $ignoreCert
            } `
            -UniqueKey "Fortinet:${deviceId}:perf:memory" `
            -DeviceId $deviceId `
            -Tags @('fortinet', 'performance', 'memory')

        # ================================================================
        # 7. PERFORMANCE MONITOR — Active Sessions
        # ================================================================
        $items += New-DiscoveredItem `
            -Name "FortiGate Sessions [$deviceName]" `
            -ItemType 'PerformanceMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                = $resourceUrl
                RestApiJsonPath           = '$.results.session[0].current'
                RestApiHttpMethod         = 'GET'
                RestApiHttpTimeoutMs      = 10000
                RestApiIgnoreCertErrors   = $ignoreCert
            } `
            -UniqueKey "Fortinet:${deviceId}:perf:sessions" `
            -DeviceId $deviceId `
            -Tags @('fortinet', 'performance', 'sessions')

        # ================================================================
        # 8. PERFORMANCE MONITOR — Session Setup Rate
        # ================================================================
        $items += New-DiscoveredItem `
            -Name "FortiGate Setup Rate [$deviceName]" `
            -ItemType 'PerformanceMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                = $resourceUrl
                RestApiJsonPath           = '$.results.setuprate[0].current'
                RestApiHttpMethod         = 'GET'
                RestApiHttpTimeoutMs      = 10000
                RestApiIgnoreCertErrors   = $ignoreCert
            } `
            -UniqueKey "Fortinet:${deviceId}:perf:setuprate" `
            -DeviceId $deviceId `
            -Tags @('fortinet', 'performance', 'setuprate')

        # ================================================================
        # 9. PERFORMANCE MONITOR — Disk Utilization
        # ================================================================
        $items += New-DiscoveredItem `
            -Name "FortiGate Disk [$deviceName]" `
            -ItemType 'PerformanceMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                = $resourceUrl
                RestApiJsonPath           = '$.results.disk[0].current'
                RestApiHttpMethod         = 'GET'
                RestApiHttpTimeoutMs      = 10000
                RestApiIgnoreCertErrors   = $ignoreCert
            } `
            -UniqueKey "Fortinet:${deviceId}:perf:disk" `
            -DeviceId $deviceId `
            -Tags @('fortinet', 'performance', 'disk')

        # ================================================================
        # 10. ACTIVE MONITOR — SD-WAN Health Checks
        # ================================================================
        $sdwanUrl = "${baseUri}/api/v2/monitor/virtual-wan/health-check"

        $items += New-DiscoveredItem `
            -Name "FortiGate SD-WAN Link Status [$deviceName]" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams @{
                RestApiUrl                  = $sdwanUrl
                RestApiMethod               = 'GET'
                RestApiTimeoutMs            = 10000
                RestApiIgnoreCertErrors     = $ignoreCert
                RestApiDownIfResponseCodeIsIn = '[400,401,403,500,502,503]'
                RestApiComparisonList       = '[]'
            } `
            -UniqueKey "Fortinet:${deviceId}:active:sdwan" `
            -DeviceId $deviceId `
            -Tags @('fortinet', 'active', 'sdwan')

        foreach ($key in $inventory.Keys) { $items[0].Attributes[$key] = $inventory[$key] }
        $items[0].Attributes['Fortinet.Hostname'] = [string]$statusResponse.results.hostname
        $items[0].Attributes['Fortinet.Version'] = [string]$statusResponse.results.version
        $validated = [Collections.Generic.List[object]]::new()
        foreach ($item in $items) {
            $url = [string]$item.MonitorParams.RestApiUrl
            if (-not $responses.ContainsKey($url)) {
                try {
                    $response = Invoke-DiscoveryRestApi -Uri $url -BearerToken $tokenValue -IgnoreCertificateErrors ([bool]$ctx.IgnoreCertErrors)
                    if (-not $response -or ($response.status -and $response.status -ne 'success')) { throw 'The API did not return a successful response.' }
                    $responses[$url] = $response
                }
                catch {
                    Write-Warning "Fortinet endpoint '$url' could not be validated: $($_.Exception.Message)"
                    $responses[$url] = $null
                }
            }
            $response = $responses[$url]
            if (-not $response) { continue }
            if ($item.ItemType -eq 'PerformanceMonitor') {
                $path = [string]$item.MonitorParams.RestApiJsonPath
                if ($path -notmatch '^\$\.results\.(cpu|mem|session|setuprate|disk)\[0\]\.current$') {
                    Write-Warning "Fortinet metric '$($item.Name)' has an unsupported JSON path; skipping it."
                    continue
                }
                $field = $Matches[1]
                $samples = @($response.results.$field)
                $value = if ($samples.Count -gt 0) { $samples[0].current } else { $null }
                $number = 0.0
                if ($null -eq $value -or -not [double]::TryParse([string]$value, [Globalization.NumberStyles]::Float,
                    [Globalization.CultureInfo]::InvariantCulture, [ref]$number) -or
                    [double]::IsNaN($number) -or [double]::IsInfinity($number)) {
                    Write-Warning "Fortinet metric '$($item.Name)' did not return a numeric sample; skipping it."
                    continue
                }
                $item.MonitorParams = @{
                    ScriptText = Get-FortinetMonitorScript -Url $url -Metric $field -IgnoreCertErrors ([bool]$ctx.IgnoreCertErrors)
                    ScriptTimeout = 30
                    ScriptImpersonateFlag = '0'
                }
            }
            else {
                $healthCheck = ''
                if ($item.UniqueKey -eq "Fortinet:${deviceId}:active:sdwan") {
                    try { $null = Get-FortinetSdwanHealth -Response $response }
                    catch {
                        Write-Warning "Fortinet SD-WAN health could not be validated: $($_.Exception.Message)"
                        continue
                    }
                    $healthCheck = 'Sdwan'
                }
                $item.MonitorParams = @{
                    PowerShellScriptText = Get-FortinetMonitorScript -Url $url -HealthCheck $healthCheck -IgnoreCertErrors ([bool]$ctx.IgnoreCertErrors)
                    PowerShellScriptTimeout = 30
                    PowerShellScriptImpersonateFlag = '0'
                }
            }
            $item.MonitorType = 'PowerShell'
            $item.Name += ' [PowerShell]'
            $validated.Add($item)
        }
        foreach ($requirement in @(
            @{ Option = 'RequiredVpnTunnels'; Kind = 'Vpn'; Url = $vpnUrl; Label = 'VPN active tunnel' }
            @{ Option = 'RequiredHaMembers'; Kind = 'Ha'; Url = "${baseUri}/api/v2/monitor/system/ha-statistics/select/"; Label = 'HA member presence' }
            @{ Option = 'RequiredLicenseStatuses'; Kind = 'License'; Url = $licenseUrl; Label = 'License status' }
        )) {
            if (-not $ctx.Options -or -not $ctx.Options[$requirement.Option]) { continue }
            foreach ($value in @($ctx.Options[$requirement.Option] | Select-Object -Unique)) {
                $name = [string]$value
                $expectedStatus = ''
                if ($requirement.Kind -eq 'License') {
                    if ($name -notmatch '^([^=]+)=([^=]+)$') { throw "Required license status '$name' must be a property path and expected status separated by '='." }
                    $name = $Matches[1]; $expectedStatus = $Matches[2]
                }
                if ([string]::IsNullOrWhiteSpace($name)) { throw "A required $($requirement.Kind) resource name cannot be empty." }
                $label = "$name"
                if ($expectedStatus) { $label += "=$expectedStatus" }
                $validated.Add((New-DiscoveredItem `
                    -Name "FortiGate $($requirement.Label) $label [$deviceName] [PowerShell]" `
                    -ItemType 'ActiveMonitor' -MonitorType 'PowerShell' `
                    -MonitorParams @{
                        PowerShellScriptText = Get-FortinetMonitorScript -Url $requirement.Url -HealthCheck $requirement.Kind -RequiredName $name -ExpectedStatus $expectedStatus -IgnoreCertErrors ([bool]$ctx.IgnoreCertErrors)
                        PowerShellScriptTimeout = 30
                        PowerShellScriptImpersonateFlag = '0'
                    } `
                    -UniqueKey "Fortinet:${deviceId}:required:$($requirement.Kind):$label" `
                    -DeviceId $deviceId -Tags @('fortinet', 'active', 'required')))
            }
        }
        $tokenValue = $null
        return $validated.ToArray()
    }

# ============================================================================
# Fortinet Discovery Dashboard Export
# ============================================================================
function Export-FortinetDiscoveryDashboardHtml {
    <#
    .SYNOPSIS
        Generates a Fortinet discovery dashboard HTML from plan data.
    .PARAMETER DashboardData
        Array of PSCustomObject rows (Device, IP, Monitor, Type, Status).
    .PARAMETER OutputPath
        File path for the generated HTML.
    .PARAMETER ReportTitle
        Dashboard title. Default: 'FortiGate Discovery Dashboard'.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$DashboardData,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$ReportTitle = 'FortiGate Discovery Dashboard'
    )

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
    else {
        Write-Error "No dashboard generator available."
    }
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAFqSpgwi2YIb03
# kugvoRq6RnPGQ/DpJPL4KiG3+VkiKqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAr
# 18jypwRxqV38b9D0kQlgM5TFxUahrIMT6YUZ7r+cJzANBgkqhkiG9w0BAQEFAASC
# AgCEM0OETfiHr3WM59Gsy2lRusWc12XVMF0gWaxa7ZLph+3PnxGhvT1EzO2wwxBr
# qAR4obc/KDE3AuCku84+Ut92h7HGbHu5TJqwEKyju+DdmZ8+u2BQxxTJKu8RApz1
# FUNoBqfEt2xRalk3Blml6sQZMUrCnQoD8o//dsijRQPwn4+NS1cTpOIM0do+YLkT
# VveZsjIjrs+yZftYWWQ7dnsdtMM8Lojpd7tcchDAoMxE3kMLmifPm2iTORA07OWs
# psRiCOhGOR9zpqvENjF0n+6E00Y00Z65mEPVjgSEPujHtCVprfO/Rv1z0GcY18H6
# JlVXrhk5HLyvb2TheIqgbhORZ8uNDblXfUJ9piMAqX9XRCqtX/EBkqrojnkD2GlH
# cjACON1CeQ66DUTX7xwT476g6SnG6ZgI9G5ZKJjAOnjseJw0OxQQlPkjkhFXNSLF
# JBvOa4dp410igMF5SagRAwaurQdJKUXXfrzqA88kXQw8JtfjFFhtAj6vNvQ1aV9a
# szbm8j0vbzKe/XW2vueTDsJHh814VvBS7Tt71qsh/P8huwtRsU/H32r0UWeuph+l
# dbVFwpyNAZg930rC3dirnmXDhR/kGDk/u7Xc5f5LK27D8cUB7ATa2RfHeblmBhW6
# 3Sv49KwznLdSqNlBogi6CHjXtffhatAe9ngNb6s2kF/jo6GCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjExMjIxODA4NTRaMC8GCSqGSIb3DQEJBDEiBCBNd5ZUPqN+
# Tekn57VLcFmtDptYoKiU+beQvJb3Vr03TTANBgkqhkiG9w0BAQEFAASCAgA9wIdN
# SsV8/Ut5T+Uvj6oopXnytCaygEx20NcGCYu0lG3g1wy0G8+NSIQByZY9z0C3KCsu
# ScxTJHjPZvAyzFxNR5yxAD5IeKjUU8Hr1gPdxugl9lI3TETKlZqmZhs5vUkZmTKV
# ttBWhm1dyWZyQC2VwjZttFDwxJVjzyOSy6m6AuyJcqreGBjShyq6Zzt6qKKSGq+3
# /x+uFeXz9S+ZhQKxIyPFRMOVDZCgbwIoRvDPJBiklb7Au1HvJenuW8baR6xn0r9D
# 7y6A9zfa23waDQHxYWxtnZm7/fSShT2Um4ZDzXISCC5vGgzsBfW06wvFChthihAG
# dXdnIT81MT/kpOF6Z4pobhAWI7oUMwtkrsobnWr/N61aZb0WqpsC7SsKnCf7BZKf
# BrFbvM/TvVWM7Fe5BsnK1cSGZ3eAB1WJgub3VHVoxuEErGw56yPPsr4k0Ozkh2JP
# B93Z2G3Jg80YnOvimQqY0lH1Udviof2AOqNklGVZRq5AQvDr2uYaVrTACwIuaXln
# 28YyLKcR97+vur6OZ5u9XGe3mjbe3CfFHUcNYQlDRw3HFXmT6miU+Wws0OoYBDeq
# 3KMqwGsY1L371+ANGxZXOXGifSlTDVwBeeNSCY7yiB9sxD7iS3ZdRMbWzVbG895O
# X3mbJcBjNjRAV3ftkJ+YzGwPpAEN9/jFS9HHnw==
# SIG # End signature block
