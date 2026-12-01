<#
.SYNOPSIS
    Nutanix discovery provider for hypervisor/cluster monitoring.

.DESCRIPTION
    Registers a Nutanix discovery provider that queries the Prism REST API
    v2.0 to discover clusters, hosts, and VMs, then builds a monitor plan.

    Active Monitors (up/down):
      - Cluster health via /api/nutanix/v2.0/cluster
      - Per-host power state via /api/nutanix/v2.0/hosts/{uuid}
      - Per-VM power state via /api/nutanix/v2.0/vms/{uuid}

    Performance Monitors (stats over time):
      - Host CPU %, memory % via host stats
      - VM CPU %, memory usage via VM stats

    Authentication:
      Nutanix Prism uses HTTP Basic Auth.
      Port 9440 (Prism Element or Prism Central).

    Prerequisites:
      1. Nutanix Prism Element or Central accessible
      2. Username + password with viewer/admin role
      3. Device attribute 'DiscoveryHelper.Nutanix' = 'true'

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

# Load Nutanix helpers
$nutanixHelperPath = Join-Path (Split-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) -Parent) 'nutanix\NutanixHelpers.ps1'
if (Test-Path $nutanixHelperPath) {
    . $nutanixHelperPath
}

# ============================================================================
# Nutanix Discovery Provider
# ============================================================================

Register-DiscoveryProvider -Name 'Nutanix' `
    -MatchAttribute 'DiscoveryHelper.Nutanix' `
    -AuthType 'BasicAuth' `
    -DefaultPort 9440 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $true `
    -DiscoverScript {
        param($ctx)

        $items = @()
        $hostTarget = $ctx.DeviceIP
        $port = $ctx.Port
        $baseUri = "https://${hostTarget}:${port}"
        $clusterUuidCandidates = @{}
        $apiPopulationLog = New-Object System.Collections.Generic.List[object]
        $apiPathLog = New-Object System.Collections.Generic.List[object]
        $inventoryEvidence = New-Object System.Collections.Generic.List[object]
        $inventoryListFailures = 0
        if (-not ($global:NutanixDiscoveryCompletenessByTarget -is [hashtable])) {
            $global:NutanixDiscoveryCompletenessByTarget = @{}
        }
        $targetCompleteness = @{
            Target           = "$hostTarget"
            Complete         = $false
            PagingVerified   = $false
            FailedApiCalls   = 0
            InventoryLists   = @()
        }
        $global:NutanixDiscoveryCompletenessByTarget[$hostTarget] = $targetCompleteness

        function Update-NutanixInventoryCompleteness {
            $targetCompleteness.InventoryLists = @($inventoryEvidence.ToArray())
            $targetCompleteness.FailedApiCalls = $inventoryListFailures
            $targetCompleteness.PagingVerified = (
                $inventoryEvidence.Count -gt 0 -and
                @($inventoryEvidence | Where-Object { -not $_.PagingVerified }).Count -eq 0
            )
            $targetCompleteness.Complete = (
                $targetCompleteness.PagingVerified -and
                $targetCompleteness.FailedApiCalls -eq 0
            )
        }

        # Ensure TLS 1.2 at minimum for Prism calls.
        if ([System.Net.ServicePointManager]::SecurityProtocol -notmatch 'Tls12') {
            [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
        }

        function Enable-NutanixCertBypass {
            if ($PSVersionTable.PSEdition -eq 'Core') { return }

            try {
                # Use a broad protocol set in PS 5.1 to avoid handshake downgrades.
                [System.Net.ServicePointManager]::SecurityProtocol = (
                    [System.Net.SecurityProtocolType]::Tls -bor
                    [System.Net.SecurityProtocolType]::Tls11 -bor
                    [System.Net.SecurityProtocolType]::Tls12
                )
            }
            catch {}

            try {
                if (-not ([System.Management.Automation.PSTypeName]'NutanixSSLValidator').Type) {
                    Add-Type -TypeDefinition @"
using System.Net;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
public static class NutanixSSLValidator {
    private static bool OnValidateCertificate(
        object sender, X509Certificate certificate,
        X509Chain chain, SslPolicyErrors sslPolicyErrors) { return true; }
    public static void OverrideValidation() {
        ServicePointManager.ServerCertificateValidationCallback =
            new RemoteCertificateValidationCallback(OnValidateCertificate);
        ServicePointManager.Expect100Continue = false;
    }
}
"@
                }
                [NutanixSSLValidator]::OverrideValidation()
            }
            catch {}

            # Extra compatibility path for older .NET call sites that still honor CertificatePolicy.
            try {
                if (-not ([System.Management.Automation.PSTypeName]'NutanixTrustAllCertsPolicy').Type) {
                    Add-Type -TypeDefinition @"
using System.Net;
using System.Security.Cryptography.X509Certificates;
public sealed class NutanixTrustAllCertsPolicy : ICertificatePolicy {
    public bool CheckValidationResult(ServicePoint srvPoint, X509Certificate certificate, WebRequest request, int certificateProblem) {
        return true;
    }
}
"@
                }
                [System.Net.ServicePointManager]::CertificatePolicy = New-Object NutanixTrustAllCertsPolicy
            }
            catch {}
        }

        # SSL bypass for PS 5.1
        if ($ctx.IgnoreCertErrors) {
            Enable-NutanixCertBypass
        }

        function Test-NutanixCertOrTlsError {
            param([string]$Message)

            if (-not $Message) { return $false }
            return (
                ($Message -match 'certificate') -or
                ($Message -match 'trust relationship') -or
                ($Message -match 'SSL/TLS') -or
                ($Message -match 'secure channel') -or
                ($Message -match 'underlying connection was closed')
            )
        }

        function Invoke-NutanixRestInternal {
            param(
                [Parameter(Mandatory = $true)][string]$Uri,
                [ValidateSet('GET', 'POST')][string]$Method = 'GET',
                [string]$Body,
                [hashtable]$Headers,
                [Microsoft.PowerShell.Commands.WebRequestSession]$WebSession
            )

            $params = @{
                Uri         = $Uri
                Method      = $Method
                ErrorAction = 'Stop'
            }
            if ($Headers) { $params.Headers = $Headers }
            if ($WebSession) {
                $params.WebSession = $WebSession
                $params.ContentType = 'application/json'
            }
            if ($Body) {
                $params.Body = $Body
                if (-not $params.ContainsKey('ContentType')) { $params.ContentType = 'application/json' }
            }

            try {
                $response = Invoke-RestMethod @params
                Add-NxApiPathLog -Endpoint $Uri -Method $Method -Outcome 'Success' -Response $response -Reason ''
                return $response
            }
            catch {
                if ($ctx.IgnoreCertErrors -and (Test-NutanixCertOrTlsError -Message $_.Exception.Message)) {
                    Enable-NutanixCertBypass
                    $response = Invoke-RestMethod @params
                    Add-NxApiPathLog -Endpoint $Uri -Method $Method -Outcome 'Success' -Response $response -Reason ''
                    return $response
                }
                Add-NxApiPathLog -Endpoint $Uri -Method $Method -Outcome 'Failed' -Response $null -Reason $_.Exception.Message
                throw
            }
        }

        # Build auth header
        $cred = $ctx.Credential
        if (-not $cred) {
            Write-Warning "Nutanix: No credentials provided."
            Update-NutanixInventoryCompleteness
            return $items
        }

        $username = $null
        $password = $null
        if ($cred.PSCredential) {
            $username = $cred.PSCredential.UserName
            $password = $cred.PSCredential.GetNetworkCredential().Password
        }
        elseif ($cred.Username) {
            $username = $cred.Username
            $password = $cred.Password
        }
        if (-not $username) {
            Write-Warning "Nutanix: Could not extract credentials."
            Update-NutanixInventoryCompleteness
            return $items
        }

        $pair = "${username}:${password}"
        $bytes = [System.Text.Encoding]::UTF8.GetBytes($pair)
        $b64 = [System.Convert]::ToBase64String($bytes)
        $authHeaders = @{
            Authorization  = "Basic $b64"
            'Content-Type' = 'application/json'
            Accept         = 'application/json'
        }
        $pcSession = New-Object Microsoft.PowerShell.Commands.WebRequestSession
        $script:pcSessionReady = $false

        function Get-NxByPath {
            param(
                [Parameter(Mandatory = $true)]$Object,
                [Parameter(Mandatory = $true)][string]$Path
            )

            $current = $Object
            foreach ($segment in ($Path -split '\.')) {
                if ($null -eq $current) { return $null }

                if ($current -is [System.Collections.IDictionary]) {
                    if ($current.Contains($segment)) { $current = $current[$segment] }
                    else { return $null }
                }
                else {
                    $prop = $current.PSObject.Properties[$segment]
                    if ($prop) { $current = $prop.Value }
                    else { return $null }
                }
            }

            return $current
        }

        function Get-NxFirst {
            param(
                [Parameter(Mandatory = $true)]$Object,
                [Parameter(Mandatory = $true)][string[]]$Paths,
                [string]$Default = ''
            )

            foreach ($path in $Paths) {
                $val = Get-NxByPath -Object $Object -Path $path
                if ($null -ne $val -and "$val" -ne '') { return "$val" }
            }
            return $Default
        }

        function Get-NxVmIp {
            param([Parameter(Mandatory = $true)]$Vm)

            $candidate = Get-NxFirst -Object $Vm -Paths @(
                'ipAddress',
                'guest.ipAddress',
                'guestTools.ipAddress',
                'networkInfo.ipv4Address.value',
                'status.resources.nic_list.0.ip_endpoint_list.0.ip'
            )
            if ($candidate -match '^\d{1,3}(\.\d{1,3}){3}$') { return $candidate }

            $nics = Get-NxByPath -Object $Vm -Path 'nics'
            if ($nics) {
                foreach ($nic in @($nics)) {
                    $nicIp = Get-NxFirst -Object $nic -Paths @(
                        'ipAddress',
                        'networkInfo.ipv4Config.ipAddress.value',
                        'networkInfo.ipv4Address.value'
                    )
                    if ($nicIp -match '^\d{1,3}(\.\d{1,3}){3}$' -and $nicIp -notlike '169.254.*') { return $nicIp }
                }
            }

            $legacyNics = Get-NxByPath -Object $Vm -Path 'vm_nics'
            if ($legacyNics) {
                foreach ($nic in @($legacyNics)) {
                    foreach ($f in @('ip_address', 'requested_ip_address')) {
                        $p = $nic.PSObject.Properties[$f]
                        if ($p -and $p.Value -match '^\d{1,3}(\.\d{1,3}){3}$' -and $p.Value -notlike '169.254.*') {
                            return "$($p.Value)"
                        }
                    }
                }
            }

            return ''
        }

        function Ensure-NutanixV3Session {
            if ($script:pcSessionReady) { return $true }

            $loginUri = "${baseUri}/api/nutanix/v3/users/login"
            $loginBody = @{ username = $username; password = $password } | ConvertTo-Json -Depth 4
            try {
                Invoke-NutanixRestInternal -Uri $loginUri -Method 'POST' -Body $loginBody -WebSession $pcSession | Out-Null
                $script:pcSessionReady = $true
                return $true
            }
            catch {
                Write-Verbose "Nutanix v3 session login failed: $($_.Exception.Message)"
                return $false
            }
        }

        # Helper to query Nutanix
        function Invoke-NutanixREST {
            param(
                [string]$Endpoint,
                [ValidateSet('GET', 'POST')][string]$Method = 'GET',
                [string]$Body
            )

            $uri = if ($Endpoint -match '^https?://') { $Endpoint } else { "${baseUri}${Endpoint}" }

            $isV3 = $Endpoint -like '/api/nutanix/v3/*'
            if ($isV3) {
                if (-not (Ensure-NutanixV3Session)) {
                    throw 'Unable to establish Nutanix v3 session.'
                }

                if ($Method -eq 'POST') {
                    return Invoke-NutanixRestInternal -Uri $uri -Method 'POST' -Body $Body -WebSession $pcSession
                }
                return Invoke-NutanixRestInternal -Uri $uri -Method 'GET' -WebSession $pcSession
            }

            if ($Method -eq 'POST') {
                return Invoke-NutanixRestInternal -Uri $uri -Method 'POST' -Body $Body -Headers $authHeaders
            }
            Invoke-NutanixRestInternal -Uri $uri -Method 'GET' -Headers $authHeaders
        }

        function Convert-NutanixResponseToList {
            param([Parameter(Mandatory = $true)]$Response)

            if ($null -eq $Response) { return @() }
            if ($Response -is [System.Array]) { return @($Response) }

            $data = Get-NxByPath -Object $Response -Path 'data'
            if ($data) {
                if ($data -is [System.Array]) { return @($data) }

                $entities = Get-NxByPath -Object $data -Path 'entities'
                if ($entities) { return @($entities) }

                $itemsNode = Get-NxByPath -Object $data -Path 'items'
                if ($itemsNode) { return @($itemsNode) }

                return @($data)
            }

            $entities2 = Get-NxByPath -Object $Response -Path 'entities'
            if ($entities2) { return @($entities2) }

            $items2 = Get-NxByPath -Object $Response -Path 'items'
            if ($items2) { return @($items2) }

            $propCount = @($Response.PSObject.Properties).Count
            if ($propCount -eq 0) { return @() }

            return @($Response)
        }

        function Get-NutanixReportedTotalCount {
            param([Parameter(Mandatory = $true)]$Response)

            foreach ($path in @(
                'metadata.totalAvailableResults',
                'metadata.total_matches',
                'metadata.totalMatches',
                'metadata.totalCount',
                'total_matches',
                'totalMatches',
                'totalCount'
            )) {
                $value = Get-NxByPath -Object $Response -Path $path
                $parsed = 0L
                if ($null -ne $value -and [long]::TryParse("$value", [ref]$parsed) -and $parsed -ge 0) {
                    return $parsed
                }
            }

            return $null
        }

        function Get-NutanixEntityList {
            param([object[]]$Endpoints)

            $lastEmptyEndpoint = $null
            $endpointFailures = New-Object System.Collections.Generic.List[string]
            foreach ($epItem in @($Endpoints)) {
                if (-not $epItem) { continue }

                $ep = $null
                $method = 'GET'
                $body = $null
                if ($epItem -is [string]) {
                    $ep = $epItem
                }
                else {
                    $ep = $epItem.Endpoint
                    if ($epItem.Method) { $method = "$($epItem.Method)" }
                    if ($epItem.Body) { $body = "$($epItem.Body)" }
                }

                try {
                    $resp = Invoke-NutanixREST -Endpoint $ep -Method $method -Body $body
                    $list = @(Convert-NutanixResponseToList -Response $resp)
                    $totalCount = Get-NutanixReportedTotalCount -Response $resp
                    $pagingVerified = ($null -ne $totalCount -and $totalCount -eq $list.Count)
                    if ($list.Count -gt 0 -or ($null -ne $totalCount -and $totalCount -eq 0)) {
                        $inventoryEvidence.Add(@{
                            Endpoint = $ep
                            Count = $list.Count
                            ReportedTotal = $totalCount
                            PagingVerified = $pagingVerified
                            EndpointFailures = @($endpointFailures.ToArray())
                            FailedApiCalls = 0
                        })
                        return @{
                            List = $list
                            Endpoint = $ep
                            PagingVerified = $pagingVerified
                            ReportedTotal = $totalCount
                        }
                    }

                    $lastEmptyEndpoint = $ep
                    Write-Verbose "Nutanix endpoint returned no entities: $ep"
                }
                catch {
                    $endpointFailures.Add("$ep : $($_.Exception.Message)")
                    Write-Verbose "Nutanix endpoint failed: $ep : $($_.Exception.Message)"
                }
            }

            $inventoryListFailures++
            $inventoryEvidence.Add(@{
                Endpoint = $lastEmptyEndpoint
                Count = 0
                ReportedTotal = $null
                PagingVerified = $false
                EndpointFailures = @($endpointFailures.ToArray())
                FailedApiCalls = 1
            })
            return @{
                List = @()
                Endpoint = $lastEmptyEndpoint
                PagingVerified = $false
                ReportedTotal = $null
            }
        }

        function Get-NutanixMetricEndpoint {
            param(
                [string[]]$Urls,
                [string[]]$CpuPaths,
                [string[]]$MemPaths
            )

            foreach ($u in @($Urls)) {
                if (-not $u) { continue }
                try {
                    $resp = Invoke-NutanixREST -Endpoint $u -Method 'GET'

                    $cpuPath = ''
                    foreach ($p in @($CpuPaths)) {
                        $v = Get-NxByPath -Object $resp -Path $p
                        if ($null -ne $v -and "$v" -ne '') {
                            $cpuPath = $p
                            break
                        }
                    }

                    $memPath = ''
                    foreach ($p in @($MemPaths)) {
                        $v = Get-NxByPath -Object $resp -Path $p
                        if ($null -ne $v -and "$v" -ne '') {
                            $memPath = $p
                            break
                        }
                    }

                    if ($cpuPath -or $memPath) {
                        return @{ Url = $u; CpuPath = $cpuPath; MemPath = $memPath }
                    }

                    Write-Verbose "Nutanix metric endpoint returned no CPU/memory stats: $u"
                }
                catch {
                    Write-Verbose "Nutanix metric endpoint probe failed: $u : $($_.Exception.Message)"
                }
            }

            return @{ Url = ''; CpuPath = ''; MemPath = '' }
        }

        function Add-NxPopulationLog {
            param(
                [string]$EntityType,
                [string]$EntityName,
                [string]$MonitorName,
                [string]$MonitorKind,
                [string]$Endpoint,
                [string]$JsonPath,
                [string]$Value,
                [string]$Status,
                [string]$Reason
            )

            [void]$apiPopulationLog.Add([pscustomobject]@{
                Timestamp  = (Get-Date).ToString('s')
                EntityType = $EntityType
                EntityName = $EntityName
                Monitor    = $MonitorName
                Kind       = $MonitorKind
                Endpoint   = $Endpoint
                JsonPath   = $JsonPath
                Value      = $Value
                Status     = $Status
                Reason     = $Reason
            })
        }

        function Get-NxResponsePropertyNames {
            param([Parameter(Mandatory = $true)]$Response)

            $names = New-Object System.Collections.Generic.List[string]
            if ($null -eq $Response) { return @() }

            if ($Response -is [System.Array]) {
                $first = @($Response | Select-Object -First 1)
                if ($first.Count -gt 0 -and $null -ne $first[0]) {
                    foreach ($prop in @($first[0].PSObject.Properties)) {
                        if ($prop.Name -and -not $names.Contains($prop.Name)) { [void]$names.Add($prop.Name) }
                    }
                }
                return @($names)
            }

            foreach ($prop in @($Response.PSObject.Properties)) {
                if ($prop.Name -and -not $names.Contains($prop.Name)) { [void]$names.Add($prop.Name) }
            }

            return @($names)
        }

        function Test-NxNumericValue {
            param($Value)

            if ($null -eq $Value) { return $false }
            $parsed = 0.0
            return [double]::TryParse("$Value", [ref]$parsed)
        }

        function Get-NxDirectNumericSamplePaths {
            param([Parameter(Mandatory = $true)]$Response)

            $paths = New-Object System.Collections.Generic.List[string]
            $dataNode = $null

            if ($Response -is [System.Collections.IDictionary]) {
                if ($Response.Contains('data')) { $dataNode = $Response['data'] }
            }
            else {
                $dataProp = $Response.PSObject.Properties['data']
                if ($dataProp) { $dataNode = $dataProp.Value }
            }

            if ($null -eq $dataNode) { return @() }

            foreach ($prop in @($dataNode.PSObject.Properties)) {
                if (-not $prop.Name) { continue }

                $propValue = $prop.Value
                if ($null -eq $propValue) { continue }

                $valueProp = $propValue.PSObject.Properties['value']
                if ($valueProp) {
                    $samples = @($valueProp.Value)
                    if ($samples.Count -gt 0 -and (Test-NxNumericValue -Value $samples[0])) {
                        if ($prop.Name -match '[^A-Za-z0-9_]') {
                            [void]$paths.Add("$.data['$($prop.Name)'].value[0]")
                        }
                        else {
                            [void]$paths.Add("$.data.$($prop.Name).value[0]")
                        }
                    }
                    continue
                }

                if (Test-NxNumericValue -Value $propValue) {
                    if ($prop.Name -match '[^A-Za-z0-9_]') {
                        [void]$paths.Add("$.data['$($prop.Name)']")
                    }
                    else {
                        [void]$paths.Add("$.data.$($prop.Name)")
                    }
                }
            }

            return @($paths)
        }

        function Get-NxResponseSummary {
            param([Parameter(Mandatory = $true)]$Response)

            $list = @()
            try { $list = @(Convert-NutanixResponseToList -Response $Response) } catch { $list = @() }

            $topLevelKeys = @(Get-NxResponsePropertyNames -Response $Response)
            $numericSamplePaths = @(Get-NxDirectNumericSamplePaths -Response $Response)
            $hasStats = ($topLevelKeys -contains 'stats') -or ($topLevelKeys -contains 'usage_stats') -or ($topLevelKeys -contains 'state') -or ($topLevelKeys -contains 'power_state') -or ($topLevelKeys -contains 'operation_mode') -or ($topLevelKeys -contains 'disk_status') -or ($topLevelKeys -contains 'marked_for_removal')
            $hasAvailability = ($topLevelKeys -contains 'state') -or ($topLevelKeys -contains 'power_state') -or ($topLevelKeys -contains 'operation_mode') -or ($topLevelKeys -contains 'disk_status') -or ($topLevelKeys -contains 'marked_for_removal')
            $moreStatsPossible = $hasStats -or ($topLevelKeys -contains 'stats') -or ($topLevelKeys -contains 'usage_stats') -or ($topLevelKeys -contains 'entities') -or ($topLevelKeys -contains 'items') -or ($topLevelKeys -contains 'data')
            $requiresArithmetic = (($numericSamplePaths -contains '$.data.storageUsageBytes.value[0]' -and $numericSamplePaths -contains '$.data.storageCapacityBytes.value[0]') -or ($numericSamplePaths -contains '$.data.overallMemoryUsageBytes.value[0]' -and $numericSamplePaths -contains '$.data.memoryCapacityBytes.value[0]'))
            $wugPerfCompatible = $numericSamplePaths.Count -gt 0

            $notes = if ($null -eq $Response) {
                'No response body returned.'
            }
            elseif ($list.Count -gt 0) {
                'Entity list returned.'
            }
            elseif ($hasStats -or $hasAvailability) {
                'Response exposes stats or availability fields.'
            }
            else {
                'Response did not expose additional stats fields.'
            }

            $compatibilityNote = if ($wugPerfCompatible) {
                'Use an indexed JSONPath to a single numeric sample for WUG REST performance monitors.'
            }
            elseif ($requiresArithmetic) {
                'Derived percent/free-space metrics require arithmetic across multiple values; WUG REST performance monitors cannot compute that directly.'
            }
            else {
                'No direct numeric sample path was detected for WUG REST performance monitor use.'
            }

            [pscustomobject]@{
                ItemCount         = $list.Count
                TopLevelKeys      = [string[]]$topLevelKeys
                NumericSamplePaths = [string[]]$numericSamplePaths
                HasStats          = [bool]$hasStats
                HasAvailability   = [bool]$hasAvailability
                MoreStatsPossible = [bool]$moreStatsPossible
                WugPerfCompatible = [bool]$wugPerfCompatible
                RequiresArithmetic = [bool]$requiresArithmetic
                CompatibilityNote = $compatibilityNote
                Notes             = $notes
            }
        }

        function Add-NxApiPathLog {
            param(
                [string]$Endpoint,
                [string]$Method,
                [string]$Outcome,
                $Response,
                [string]$Reason,
                [string]$EntityType,
                [string]$EntityName,
                [string]$Purpose,
                [string]$ResolvedJsonPath,
                [string]$ResolvedValue,
                [string[]]$CandidateJsonPaths
            )

            $summary = $null
            if ($null -ne $Response) {
                $summary = Get-NxResponseSummary -Response $Response
            }

            [void]$apiPathLog.Add([pscustomobject]@{
                Timestamp         = (Get-Date).ToString('s')
                EntityType        = $EntityType
                EntityName        = $EntityName
                Purpose           = $Purpose
                Endpoint          = $Endpoint
                Method            = $Method
                Outcome           = $Outcome
                ItemCount         = if ($summary) { $summary.ItemCount } else { 0 }
                TopLevelKeys      = if ($summary) { [string[]]$summary.TopLevelKeys } else { @() }
                NumericSamplePaths = if ($summary) { [string[]]$summary.NumericSamplePaths } else { @() }
                CandidateJsonPaths = if ($CandidateJsonPaths) { [string[]]$CandidateJsonPaths } else { @() }
                ResolvedJsonPath  = $ResolvedJsonPath
                ResolvedValue     = $ResolvedValue
                HasStats          = if ($summary) { $summary.HasStats } else { $false }
                HasAvailability   = if ($summary) { $summary.HasAvailability } else { $false }
                MoreStatsPossible = if ($summary) { $summary.MoreStatsPossible } else { $false }
                WugPerfCompatible = if ($summary) { ($summary.WugPerfCompatible -or (Test-NxNumericValue -Value $ResolvedValue)) } else { (Test-NxNumericValue -Value $ResolvedValue) }
                RequiresArithmetic = if ($summary) { $summary.RequiresArithmetic } else { $false }
                Reason            = $Reason
                CompatibilityNote = if ($summary) { $summary.CompatibilityNote } else { '' }
                Notes             = if ($summary) { $summary.Notes } else { $Reason }
            })
        }

        function Get-NxBySegments {
            param(
                [Parameter(Mandatory = $true)]$Object,
                [Parameter(Mandatory = $true)][string[]]$Segments
            )

            $current = $Object
            foreach ($segment in $Segments) {
                if ($null -eq $current) { return $null }

                if ($current -is [System.Collections.IList] -and $segment -match '^\d+$') {
                    $idx = [int]$segment
                    if ($idx -lt $current.Count) { $current = $current[$idx] }
                    else { return $null }
                    continue
                }

                if ($current -is [System.Collections.IDictionary]) {
                    if ($current.Contains($segment)) { $current = $current[$segment] }
                    else { return $null }
                }
                else {
                    $prop = $current.PSObject.Properties[$segment]
                    if ($prop) { $current = $prop.Value }
                    else { return $null }
                }
            }

            return $current
        }

        function Resolve-NxMonitorValue {
            param(
                [string]$Endpoint,
                $Response,
                [object[]]$Candidates
            )

            function Get-NxAbsoluteEndpoint {
                param([string]$Value)

                if (-not $Value) { return $Value }
                if ($Value -match '^https?://') { return $Value }
                return "${baseUri}${Value}"
            }

            $responseCache = @{}
            $candidateJsonPaths = @($Candidates | ForEach-Object { $_.JsonPath })
            $lastReason = 'No non-empty value found for expected path(s).'
            $normalizedEndpoint = Get-NxAbsoluteEndpoint -Value $Endpoint

            if ($Endpoint -and $Response) {
                $responseCache[$normalizedEndpoint] = $Response
            }

            if ($Endpoint -and -not $responseCache.ContainsKey($normalizedEndpoint)) {
                try {
                    $responseCache[$normalizedEndpoint] = Invoke-NutanixREST -Endpoint $Endpoint -Method 'GET'
                }
                catch {
                    $lastReason = $_.Exception.Message
                    $responseCache[$normalizedEndpoint] = $null
                }
            }

            if ($Candidates.Count -eq 0 -and $Endpoint) {
                $resp = $responseCache[$normalizedEndpoint]
                if ($resp) {
                    Add-NxApiPathLog -Endpoint $normalizedEndpoint -Method 'GET' -Outcome 'Unresolved' -Response $resp -Reason $lastReason -Purpose 'MonitorValue' -ResolvedJsonPath '' -ResolvedValue '' -CandidateJsonPaths $candidateJsonPaths
                }
                return @{ Valid = $false; Endpoint = $normalizedEndpoint; JsonPath = ''; Value = ''; Reason = $lastReason; Response = $resp }
            }

            foreach ($candidate in @($Candidates)) {
                if (-not $candidate) { continue }
                $segments = @($candidate.Segments)
                if ($segments.Count -eq 0) { continue }

                $candidateEndpoint = $Endpoint
                if ($candidate.Endpoint) { $candidateEndpoint = "$($candidate.Endpoint)" }
                if (-not $candidateEndpoint) { continue }
                $absoluteCandidateEndpoint = Get-NxAbsoluteEndpoint -Value $candidateEndpoint

                if (-not $responseCache.ContainsKey($absoluteCandidateEndpoint)) {
                    try {
                        $responseCache[$absoluteCandidateEndpoint] = Invoke-NutanixREST -Endpoint $candidateEndpoint -Method 'GET'
                    }
                    catch {
                        $lastReason = $_.Exception.Message
                        $responseCache[$absoluteCandidateEndpoint] = $null
                        continue
                    }
                }

                $resp = $responseCache[$absoluteCandidateEndpoint]
                if (-not $resp) { continue }

                $v = Get-NxBySegments -Object $resp -Segments $segments
                if ($v -is [System.Array]) {
                    $v = @($v | Where-Object { $null -ne $_ -and "$_" -ne '' } | Select-Object -First 1)
                    if ($v.Count -gt 0) { $v = $v[0] } else { $v = $null }
                }

                if ($null -ne $v -and "${v}" -ne '') {
                    Add-NxApiPathLog -Endpoint $absoluteCandidateEndpoint -Method 'GET' -Outcome 'Resolved' -Response $resp -Reason '' -Purpose 'MonitorValue' -ResolvedJsonPath "$($candidate.JsonPath)" -ResolvedValue "${v}" -CandidateJsonPaths $candidateJsonPaths
                    return @{ Valid = $true; Endpoint = $absoluteCandidateEndpoint; JsonPath = "$($candidate.JsonPath)"; Value = "${v}"; Reason = ''; Response = $resp }
                }
            }

            $lastEndpoint = $Endpoint
            if ($Candidates.Count -gt 0 -and $Candidates[-1] -and $Candidates[-1].Endpoint) {
                $lastEndpoint = "$($Candidates[-1].Endpoint)"
            }
            $absoluteLastEndpoint = Get-NxAbsoluteEndpoint -Value $lastEndpoint
            $lastResponse = $null
            if ($absoluteLastEndpoint -and $responseCache.ContainsKey($absoluteLastEndpoint)) {
                $lastResponse = $responseCache[$absoluteLastEndpoint]
            }

            Add-NxApiPathLog -Endpoint $absoluteLastEndpoint -Method 'GET' -Outcome 'Unresolved' -Response $lastResponse -Reason $lastReason -Purpose 'MonitorValue' -ResolvedJsonPath '' -ResolvedValue '' -CandidateJsonPaths $candidateJsonPaths
            return @{ Valid = $false; Endpoint = $absoluteLastEndpoint; JsonPath = ''; Value = ''; Reason = $lastReason; Response = $lastResponse }
        }

        function New-NxStringDoesNotContainComparison {
            param(
                [Parameter(Mandatory = $true)][string]$JsonPathQuery,
                [Parameter(Mandatory = $true)][string]$ExpectedValue
            )

            "[{`"JsonPathQuery`":`"$JsonPathQuery`",`"AttributeType`":1,`"ComparisonType`":3,`"CompareValue`":`"$ExpectedValue`"}]"
        }

        function New-NxStatsQueryEndpoint {
            param(
                [Parameter(Mandatory = $true)][string]$BaseEndpoint,
                [Parameter(Mandatory = $true)][string]$Select,
                [string]$StatType = 'LAST',
                [int]$SamplingInterval = 30,
                [int]$LookbackMinutes = 5
            )

            $utcNow = (Get-Date).ToUniversalTime()
            $startUtc = $utcNow.AddMinutes(-1 * [Math]::Abs($LookbackMinutes)).ToString('yyyy-MM-ddTHH:mm:ssZ')
            $endUtc = $utcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')

            "{0}?`$startTime={1}&`$endTime={2}&`$samplingInterval={3}&`$statType={4}&`$select={5}" -f $BaseEndpoint, $startUtc, $endUtc, $SamplingInterval, $StatType, $Select
        }

        Write-Host "  Querying Nutanix v4.1 APIs at $hostTarget..." -ForegroundColor DarkGray

        # --- Clusters (required endpoints) ---
        $clusterResult = Get-NutanixEntityList -Endpoints @(
            '/api/clustermgmt/v4.1/config/clusters',
            '/api/nutanix/v2.0/cluster',
            @{ Endpoint = '/api/nutanix/v3/clusters/list'; Method = 'POST'; Body = '{"kind":"cluster","length":200,"offset":0}' }
        )
        $clusters = @($clusterResult.List)
        $clusterEndpointUsed = $clusterResult.Endpoint
        if ($clusters.Count -eq 0) {
            Write-Warning "Nutanix: Could not query clusters at $hostTarget using known v4.1/v2 endpoints."
            Update-NutanixInventoryCompleteness
            return $items
        }

        Write-Host "  Found $($clusters.Count) cluster object(s)" -ForegroundColor DarkGray

        foreach ($cluster in $clusters) {
            $clusterExtId = Get-NxFirst -Object $cluster -Paths @('extId', 'uuid', 'cluster_uuid', 'metadata.uuid') -Default $hostTarget
            $clusterIdRaw = Get-NxFirst -Object $cluster -Paths @('id') -Default ''
            if ($clusterExtId) { $clusterUuidCandidates[$clusterExtId] = $true }
            if ($clusterIdRaw) {
                $clusterUuidCandidates[$clusterIdRaw] = $true
                if ($clusterIdRaw -like '*::*') {
                    $clusterUuidCandidates[($clusterIdRaw -split '::')[0]] = $true
                }
            }
            $clusterName = Get-NxFirst -Object $cluster -Paths @('name', 'cluster_name', 'status.name', 'spec.name', 'status.name') -Default $hostTarget
            $clusterIp = Get-NxFirst -Object $cluster -Paths @(
                'cluster_external_ipaddress',
                'clusterExternalIPAddress',
                'network.externalAddress.ipv4.value',
                'status.resources.network.externalAddress.ipv4.value'
            ) -Default $hostTarget

            $clusterUsesV4 = $clusterEndpointUsed -and ($clusterEndpointUsed -like '/api/clustermgmt/*')
            $clusterUsesV3 = $clusterEndpointUsed -and ($clusterEndpointUsed -like '/api/nutanix/v3/*')
            if ($clusterUsesV4) {
                $clusterConfigUrl = "${baseUri}/api/clustermgmt/v4.1/config/clusters/${clusterExtId}"
                $clusterStatsUrl  = "${baseUri}/api/clustermgmt/v4.1/stats/clusters/${clusterExtId}"
            }
            elseif ($clusterUsesV3) {
                $clusterConfigUrl = "${baseUri}/api/nutanix/v3/clusters/list"
                $clusterStatsUrl  = "${baseUri}/api/nutanix/v3/clusters/list"
            }
            else {
                $clusterConfigUrl = "${baseUri}/api/nutanix/v2.0/cluster"
                $clusterStatsUrl  = "${baseUri}/api/nutanix/v2.0/cluster/stats/"
            }

            $clusterAttrs = @{
                'DiscoveryHelper.Nutanix' = 'true'
                'Nutanix.DeviceType'      = 'Cluster'
                'Nutanix.ClusterName'     = $clusterName
                'Nutanix.ClusterUuid'     = $clusterExtId
                'Nutanix.ClusterExtId'    = $clusterExtId
                'Nutanix.ClusterIP'       = $clusterIp
                'Nutanix.IPAddress'       = $clusterIp
                'Nutanix.ApiFamily'       = if ($clusterUsesV4) { 'v4' } elseif ($clusterUsesV3) { 'v3' } else { 'v2' }
                'Vendor'                  = 'Nutanix'
            }

            $clusterOpMode = Get-NxFirst -Object $cluster -Paths @('operation_mode', 'operationMode', 'status.operation_mode') -Default ''
            Add-NxPopulationLog -EntityType 'Cluster' -EntityName $clusterName -MonitorName 'EntityPopulate' -MonitorKind 'Info' -Endpoint $clusterConfigUrl -JsonPath "['operation_mode']" -Value $clusterOpMode -Status 'Captured' -Reason ''

            if ($clusterOpMode) {
                $clusterCompare = New-NxStringDoesNotContainComparison -JsonPathQuery "['operation_mode']" -ExpectedValue 'NORMAL'
                $items += New-DiscoveredItem `
                    -Name "Nutanix Cluster Health - $clusterName" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams @{
                        RestApiUrl                    = $clusterConfigUrl
                        RestApiMethod                 = 'GET'
                        RestApiTimeoutMs              = 15000
                        RestApiUseAnonymous           = '0'
                        RestApiDownIfResponseCodeIsIn = '[401,403,404,500,502,503]'
                        RestApiComparisonList         = $clusterCompare
                    } `
                    -UniqueKey "Nutanix:${clusterExtId}:active:cluster" `
                    -Attributes $clusterAttrs `
                    -Tags @('nutanix', 'cluster', $clusterName)
                Add-NxPopulationLog -EntityType 'Cluster' -EntityName $clusterName -MonitorName "Nutanix Cluster Health - $clusterName" -MonitorKind 'Active' -Endpoint $clusterConfigUrl -JsonPath "['operation_mode']" -Value $clusterOpMode -Status 'Created' -Reason ''
            }
            else {
                Add-NxPopulationLog -EntityType 'Cluster' -EntityName $clusterName -MonitorName "Nutanix Cluster Health - $clusterName" -MonitorKind 'Active' -Endpoint $clusterConfigUrl -JsonPath "['operation_mode']" -Value '' -Status 'Skipped' -Reason 'operation_mode not present.'
                Write-Verbose "Skipping cluster health monitor '$clusterName' because operation_mode was not present."
            }

            $clusterV4StatsEndpoint = "/api/clustermgmt/v4.1/stats/clusters/${clusterExtId}"
            $clusterCpuProbe = Resolve-NxMonitorValue -Endpoint $clusterV4StatsEndpoint -Candidates @(
                @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $clusterV4StatsEndpoint -Select 'hypervisorCpuUsagePpm,hypervisor_cpu_usage_ppm,stats' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.hypervisorCpuUsagePpm.value[0]'; Segments = @('data', 'hypervisorCpuUsagePpm', 'value', '0') },
                @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $clusterV4StatsEndpoint -Select 'hypervisorCpuUsagePpm,hypervisor_cpu_usage_ppm,stats' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.hypervisor_cpu_usage_ppm.value[0]'; Segments = @('data', 'hypervisor_cpu_usage_ppm', 'value', '0') },
                @{ Endpoint = '/api/nutanix/v2.0/cluster/stats/?metrics=hypervisor_cpu_usage_ppm'; JsonPath = '$.stats_specific_responses[0].values[0]'; Segments = @('stats_specific_responses', '0', 'values', '0') },
                @{ Endpoint = '/api/nutanix/v2.0/cluster/stats/?metrics=hypervisor_cpu_usage_ppm'; JsonPath = '$.hypervisor_cpu_usage_ppm'; Segments = @('hypervisor_cpu_usage_ppm') }
            )
            if ($clusterCpuProbe.Valid) {
                $items += New-DiscoveredItem `
                    -Name "Cluster CPU ppm - $clusterName (nutanix)" `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams @{
                        RestApiUrl                = $clusterCpuProbe.Endpoint
                        RestApiJsonPath           = $clusterCpuProbe.JsonPath
                        RestApiHttpMethod         = 'GET'
                        RestApiHttpTimeoutMs      = '15000'
                        RestApiUseAnonymousAccess = '0'
                        _MetricName               = 'cluster_cpu_usage_ppm'
                        _MetricDisplayName        = 'Cluster CPU Usage (ppm)'
                    } `
                    -UniqueKey "Nutanix:${clusterExtId}:perf:cluster:cpu" `
                    -Attributes $clusterAttrs `
                    -Tags @('nutanix', 'cluster', $clusterName, 'cpu')
                Add-NxPopulationLog -EntityType 'Cluster' -EntityName $clusterName -MonitorName "Cluster CPU ppm - $clusterName (nutanix)" -MonitorKind 'Performance' -Endpoint $clusterCpuProbe.Endpoint -JsonPath $clusterCpuProbe.JsonPath -Value $clusterCpuProbe.Value -Status 'Created' -Reason ''
            }
            else {
                Add-NxPopulationLog -EntityType 'Cluster' -EntityName $clusterName -MonitorName "Cluster CPU ppm - $clusterName (nutanix)" -MonitorKind 'Performance' -Endpoint $clusterV4StatsEndpoint -JsonPath '' -Value '' -Status 'Skipped' -Reason $clusterCpuProbe.Reason
            }

            $clusterMemProbe = Resolve-NxMonitorValue -Endpoint $clusterV4StatsEndpoint -Candidates @(
                @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $clusterV4StatsEndpoint -Select 'hypervisorMemoryUsagePpm,hypervisor_memory_usage_ppm,stats' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.hypervisorMemoryUsagePpm.value[0]'; Segments = @('data', 'hypervisorMemoryUsagePpm', 'value', '0') },
                @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $clusterV4StatsEndpoint -Select 'hypervisorMemoryUsagePpm,hypervisor_memory_usage_ppm,stats' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.hypervisor_memory_usage_ppm.value[0]'; Segments = @('data', 'hypervisor_memory_usage_ppm', 'value', '0') },
                @{ Endpoint = '/api/nutanix/v2.0/cluster/stats/?metrics=hypervisor_memory_usage_ppm'; JsonPath = '$.stats_specific_responses[0].values[0]'; Segments = @('stats_specific_responses', '0', 'values', '0') },
                @{ Endpoint = '/api/nutanix/v2.0/cluster/stats/?metrics=hypervisor_memory_usage_ppm'; JsonPath = '$.hypervisor_memory_usage_ppm'; Segments = @('hypervisor_memory_usage_ppm') }
            )
            if ($clusterMemProbe.Valid) {
                $items += New-DiscoveredItem `
                    -Name "Cluster Memory ppm - $clusterName (nutanix)" `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams @{
                        RestApiUrl                = $clusterMemProbe.Endpoint
                        RestApiJsonPath           = $clusterMemProbe.JsonPath
                        RestApiHttpMethod         = 'GET'
                        RestApiHttpTimeoutMs      = '15000'
                        RestApiUseAnonymousAccess = '0'
                        _MetricName               = 'cluster_memory_usage_ppm'
                        _MetricDisplayName        = 'Cluster Memory Usage (ppm)'
                    } `
                    -UniqueKey "Nutanix:${clusterExtId}:perf:cluster:memory" `
                    -Attributes $clusterAttrs `
                    -Tags @('nutanix', 'cluster', $clusterName, 'memory')
                Add-NxPopulationLog -EntityType 'Cluster' -EntityName $clusterName -MonitorName "Cluster Memory ppm - $clusterName (nutanix)" -MonitorKind 'Performance' -Endpoint $clusterMemProbe.Endpoint -JsonPath $clusterMemProbe.JsonPath -Value $clusterMemProbe.Value -Status 'Created' -Reason ''
            }
            else {
                Add-NxPopulationLog -EntityType 'Cluster' -EntityName $clusterName -MonitorName "Cluster Memory ppm - $clusterName (nutanix)" -MonitorKind 'Performance' -Endpoint $clusterV4StatsEndpoint -JsonPath '' -Value '' -Status 'Skipped' -Reason $clusterMemProbe.Reason
            }

            $hostResult = Get-NutanixEntityList -Endpoints @(
                "/api/clustermgmt/v4.1/config/clusters/${clusterExtId}/hosts",
                '/api/nutanix/v2.0/hosts',
                '/api/nutanix/v2.0/hosts/',
                @{ Endpoint = '/api/nutanix/v3/hosts/list'; Method = 'POST'; Body = '{"kind":"host","length":500,"offset":0}' }
            )
            $hosts = @($hostResult.List)
            $hostEndpointUsed = $hostResult.Endpoint

            Write-Host "  Cluster '$clusterName': found $($hosts.Count) host object(s)" -ForegroundColor DarkGray

            foreach ($h in $hosts) {
                $hExtId = Get-NxFirst -Object $h -Paths @('extId', 'uuid', 'metadata.uuid') -Default ''
                if (-not $hExtId) { continue }

                $hostClusterUuid = Get-NxFirst -Object $h -Paths @('cluster_uuid', 'clusterUuid', 'cluster.extId') -Default ''
                if ($hostClusterUuid) { $clusterUuidCandidates[$hostClusterUuid] = $true }

                $hName = Get-NxFirst -Object $h -Paths @('name', 'hostName', 'hypervisor_hostname', 'status.name', 'spec.name') -Default "Host-$hExtId"
                $hIp = Get-NxFirst -Object $h -Paths @(
                    'hypervisor_address',
                    'service_vmexternal_ip',
                    'status.resources.network.ipv4.value',
                    'ipAddress'
                ) -Default ''
                if (-not $hIp) { $hIp = $hostTarget }

                $hostUsesV4 = $hostEndpointUsed -and ($hostEndpointUsed -like '/api/clustermgmt/*')
                $hostUsesV3 = $hostEndpointUsed -and ($hostEndpointUsed -like '/api/nutanix/v3/*')
                $hostHealthUrl = ''
                if ($hostUsesV4) {
                    $hostHealthUrl = "${baseUri}/api/clustermgmt/v4.1/config/hosts/${hExtId}"
                }
                elseif ($hostUsesV3) {
                    $hostHealthUrl = "${baseUri}/api/nutanix/v3/hosts/list"
                }
                else {
                    $hostHealthUrl = "${baseUri}/api/nutanix/v2.0/hosts/${hExtId}"
                }

                $hostDetail = $null
                if ($hostHealthUrl -like "${baseUri}/api/nutanix/v2.0/*") {
                    try { $hostDetail = Invoke-NutanixREST -Endpoint $hostHealthUrl -Method 'GET' } catch { }
                }

                $hostCvmIp = Get-NxFirst -Object $h -Paths @('service_vmexternal_ip', 'controllerVmIp', 'controllerVmExternalIp') -Default ''
                $hostMemCapacityBytes = Get-NxFirst -Object $h -Paths @('memory_capacity_in_bytes', 'memoryCapacityBytes', 'resources.memoryCapacityBytes') -Default ''

                $hostAttrs = @{
                    'DiscoveryHelper.Nutanix' = 'true'
                    'Nutanix.DeviceType'      = 'Host'
                    'Nutanix.ClusterName'     = $clusterName
                    'Nutanix.ClusterExtId'    = $clusterExtId
                    'Nutanix.HostName'        = $hName
                    'Nutanix.HostUuid'        = $hExtId
                    'Nutanix.HostExtId'       = $hExtId
                    'Nutanix.HostIP'          = $hIp
                    'Nutanix.HostCvmIP'       = $hostCvmIp
                    'Nutanix.HostMemoryCapacityBytes' = $hostMemCapacityBytes
                    'Nutanix.IPAddress'       = $hIp
                    'Nutanix.ApiFamily'       = if ($hostUsesV4) { 'v4' } elseif ($hostUsesV3) { 'v3' } else { 'v2' }
                    'Vendor'                  = 'Nutanix'
                }

                $hostStateProbe = Resolve-NxMonitorValue -Endpoint $hostHealthUrl -Response $hostDetail -Candidates @(
                    @{ JsonPath = "['state']"; Segments = @('state') }
                )
                Add-NxPopulationLog -EntityType 'Host' -EntityName $hName -MonitorName 'EntityPopulate' -MonitorKind 'Info' -Endpoint $hostHealthUrl -JsonPath "['state']" -Value $hostStateProbe.Value -Status 'Captured' -Reason ''
                if ($hostStateProbe.Valid) {
                    $hostCompare = New-NxStringDoesNotContainComparison -JsonPathQuery "['state']" -ExpectedValue 'NORMAL'
                    $items += New-DiscoveredItem `
                        -Name "Nutanix Host Health - $hName" `
                        -ItemType 'ActiveMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                    = $hostHealthUrl
                            RestApiMethod                 = 'GET'
                            RestApiTimeoutMs              = 15000
                            RestApiUseAnonymous           = '0'
                            RestApiDownIfResponseCodeIsIn = '[401,403,404,500,502,503]'
                            RestApiComparisonList         = $hostCompare
                        } `
                        -UniqueKey "Nutanix:${clusterExtId}:host:${hExtId}:active:health" `
                        -Attributes $hostAttrs `
                        -Tags @('nutanix', 'host', $hName)
                    Add-NxPopulationLog -EntityType 'Host' -EntityName $hName -MonitorName "Nutanix Host Health - $hName" -MonitorKind 'Active' -Endpoint $hostHealthUrl -JsonPath "['state']" -Value $hostStateProbe.Value -Status 'Created' -Reason ''
                }
                else {
                    Add-NxPopulationLog -EntityType 'Host' -EntityName $hName -MonitorName "Nutanix Host Health - $hName" -MonitorKind 'Active' -Endpoint $hostHealthUrl -JsonPath "['state']" -Value '' -Status 'Skipped' -Reason $hostStateProbe.Reason
                }

                $hostV4StatsEndpoint = "/api/clustermgmt/v4.1/stats/clusters/${clusterExtId}/hosts/${hExtId}"
                $hostCpuProbe = Resolve-NxMonitorValue -Endpoint $hostV4StatsEndpoint -Candidates @(
                    @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $hostV4StatsEndpoint -Select 'hypervisorCpuUsagePpm,hypervisor_cpu_usage_ppm,cpuUsagePpm,stats' -StatType 'AVG' -SamplingInterval 30); JsonPath = '$.data.hypervisorCpuUsagePpm.value[0]'; Segments = @('data', 'hypervisorCpuUsagePpm', 'value', '0') },
                    @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $hostV4StatsEndpoint -Select 'hypervisorCpuUsagePpm,hypervisor_cpu_usage_ppm,cpuUsagePpm,stats' -StatType 'AVG' -SamplingInterval 30); JsonPath = '$.data.hypervisor_cpu_usage_ppm.value[0]'; Segments = @('data', 'hypervisor_cpu_usage_ppm', 'value', '0') },
                    @{ Endpoint = $hostHealthUrl; JsonPath = '$.stats.hypervisor_cpu_usage_ppm'; Segments = @('stats', 'hypervisor_cpu_usage_ppm') },
                    @{ Endpoint = $hostHealthUrl; JsonPath = '$.hypervisor_cpu_usage_ppm'; Segments = @('hypervisor_cpu_usage_ppm') }
                )
                if ($hostCpuProbe.Valid) {
                    $items += New-DiscoveredItem `
                        -Name "CPU Usage % - $hName (nutanix)" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                = $hostCpuProbe.Endpoint
                            RestApiJsonPath           = $hostCpuProbe.JsonPath
                            RestApiHttpMethod         = 'GET'
                            RestApiHttpTimeoutMs      = '15000'
                            RestApiUseAnonymousAccess = '0'
                            _MetricName               = 'cpu_usage_ppm'
                            _MetricDisplayName        = 'CPU Usage (ppm)'
                        } `
                        -UniqueKey "Nutanix:${clusterExtId}:host:${hExtId}:perf:cpu" `
                        -Attributes $hostAttrs `
                        -Tags @('nutanix', 'host', $hName, 'cpu')
                    Add-NxPopulationLog -EntityType 'Host' -EntityName $hName -MonitorName "CPU Usage % - $hName (nutanix)" -MonitorKind 'Performance' -Endpoint $hostCpuProbe.Endpoint -JsonPath $hostCpuProbe.JsonPath -Value $hostCpuProbe.Value -Status 'Created' -Reason ''
                }
                else {
                    Add-NxPopulationLog -EntityType 'Host' -EntityName $hName -MonitorName "CPU Usage % - $hName (nutanix)" -MonitorKind 'Performance' -Endpoint $hostV4StatsEndpoint -JsonPath '' -Value '' -Status 'Skipped' -Reason $hostCpuProbe.Reason
                }

                $hostMemProbe = Resolve-NxMonitorValue -Endpoint $hostV4StatsEndpoint -Candidates @(
                    @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $hostV4StatsEndpoint -Select 'hypervisorMemoryUsagePpm,hypervisor_memory_usage_ppm,memoryUsagePpm,stats' -StatType 'AVG' -SamplingInterval 30); JsonPath = '$.data.hypervisorMemoryUsagePpm.value[0]'; Segments = @('data', 'hypervisorMemoryUsagePpm', 'value', '0') },
                    @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $hostV4StatsEndpoint -Select 'hypervisorMemoryUsagePpm,hypervisor_memory_usage_ppm,memoryUsagePpm,stats' -StatType 'AVG' -SamplingInterval 30); JsonPath = '$.data.hypervisor_memory_usage_ppm.value[0]'; Segments = @('data', 'hypervisor_memory_usage_ppm', 'value', '0') },
                    @{ Endpoint = $hostHealthUrl; JsonPath = '$.stats.hypervisor_memory_usage_ppm'; Segments = @('stats', 'hypervisor_memory_usage_ppm') },
                    @{ Endpoint = $hostHealthUrl; JsonPath = '$.hypervisor_memory_usage_ppm'; Segments = @('hypervisor_memory_usage_ppm') }
                )
                if ($hostMemProbe.Valid) {
                    $items += New-DiscoveredItem `
                        -Name "Memory Usage % - $hName (nutanix)" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                = $hostMemProbe.Endpoint
                            RestApiJsonPath           = $hostMemProbe.JsonPath
                            RestApiHttpMethod         = 'GET'
                            RestApiHttpTimeoutMs      = '15000'
                            RestApiUseAnonymousAccess = '0'
                            _MetricName               = 'memory_usage_ppm'
                            _MetricDisplayName        = 'Memory Usage (ppm)'
                        } `
                        -UniqueKey "Nutanix:${clusterExtId}:host:${hExtId}:perf:memory" `
                        -Attributes $hostAttrs `
                        -Tags @('nutanix', 'host', $hName, 'memory')
                    Add-NxPopulationLog -EntityType 'Host' -EntityName $hName -MonitorName "Memory Usage % - $hName (nutanix)" -MonitorKind 'Performance' -Endpoint $hostMemProbe.Endpoint -JsonPath $hostMemProbe.JsonPath -Value $hostMemProbe.Value -Status 'Created' -Reason ''
                }
                else {
                    Add-NxPopulationLog -EntityType 'Host' -EntityName $hName -MonitorName "Memory Usage % - $hName (nutanix)" -MonitorKind 'Performance' -Endpoint $hostV4StatsEndpoint -JsonPath '' -Value '' -Status 'Skipped' -Reason $hostMemProbe.Reason
                }
            }

            $diskResult = Get-NutanixEntityList -Endpoints @(
                '/api/clustermgmt/v4.1/config/disks',
                '/api/nutanix/v2.0/disks',
                '/api/nutanix/v2.0/disks/',
                @{ Endpoint = '/api/nutanix/v3/disks/list'; Method = 'POST'; Body = '{"kind":"disk","length":500,"offset":0}' }
            )
            $disks = @($diskResult.List)
            $diskEndpointUsed = $diskResult.Endpoint
            foreach ($disk in $disks) {
                $diskExtId = Get-NxFirst -Object $disk -Paths @('extId', 'disk_uuid', 'uuid', 'metadata.uuid') -Default ''
                if (-not $diskExtId) { continue }

                $diskName = Get-NxFirst -Object $disk -Paths @('name', 'serialNumber', 'status.name') -Default "Disk-$diskExtId"
                $diskUsesV4 = $diskEndpointUsed -and ($diskEndpointUsed -like '/api/clustermgmt/*')
                $diskUsesV3 = $diskEndpointUsed -and ($diskEndpointUsed -like '/api/nutanix/v3/*')
                if ($diskUsesV4) {
                    $diskStatsUrl = "${baseUri}/api/clustermgmt/v4.1/stats/disks/${diskExtId}"
                }
                elseif ($diskUsesV3) {
                    $diskStatsUrl = "${baseUri}/api/nutanix/v3/disks/list"
                }
                else {
                    $diskStatsUrl = "${baseUri}/api/nutanix/v2.0/disks/${diskExtId}"
                }

                $diskHostName = Get-NxFirst -Object $disk -Paths @('hostName', 'nodeUuid', 'status.resources.hostReference.name') -Default ''
                $diskHostExtId = Get-NxFirst -Object $disk -Paths @('hostExtId', 'nodeUuid', 'status.resources.hostReference.extId') -Default ''
                $diskState = Get-NxFirst -Object $disk -Paths @('state', 'status.state') -Default ''

                $diskAttrs = @{
                    'DiscoveryHelper.Nutanix' = 'true'
                    'Nutanix.DeviceType'      = 'Disk'
                    'Nutanix.ClusterName'     = $clusterName
                    'Nutanix.ClusterExtId'    = $clusterExtId
                    'Nutanix.DiskName'        = $diskName
                    'Nutanix.DiskExtId'       = $diskExtId
                    'Nutanix.DiskState'       = $diskState
                    'Nutanix.DiskHostName'    = $diskHostName
                    'Nutanix.DiskHostExtId'   = $diskHostExtId
                    'Nutanix.IPAddress'       = '0.0.0.0'
                    'Nutanix.ApiFamily'       = if ($diskUsesV4) { 'v4' } elseif ($diskUsesV3) { 'v3' } else { 'v2' }
                    'Vendor'                  = 'Nutanix'
                }

                $diskStateProbe = Resolve-NxMonitorValue -Endpoint $diskStatsUrl -Response $disk -Candidates @(
                    @{ JsonPath = "['disk_status']"; Segments = @('disk_status') },
                    @{ JsonPath = "['state']"; Segments = @('state') }
                )
                Add-NxPopulationLog -EntityType 'Disk' -EntityName $diskName -MonitorName 'EntityPopulate' -MonitorKind 'Info' -Endpoint $diskStatsUrl -JsonPath "['disk_status']" -Value $diskStateProbe.Value -Status 'Captured' -Reason ''
                if ($diskStateProbe.Valid) {
                    $diskCompare = New-NxStringDoesNotContainComparison -JsonPathQuery "['disk_status']" -ExpectedValue 'NORMAL'
                    $items += New-DiscoveredItem `
                        -Name "Nutanix Disk Health - $diskName" `
                        -ItemType 'ActiveMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                    = $diskStatsUrl
                            RestApiMethod                 = 'GET'
                            RestApiTimeoutMs              = 15000
                            RestApiUseAnonymous           = '0'
                            RestApiDownIfResponseCodeIsIn = '[401,403,404,500,502,503]'
                            RestApiComparisonList         = $diskCompare
                        } `
                        -UniqueKey "Nutanix:${clusterExtId}:disk:${diskExtId}:active:health" `
                        -Attributes $diskAttrs `
                        -Tags @('nutanix', 'disk', $diskName)
                    Add-NxPopulationLog -EntityType 'Disk' -EntityName $diskName -MonitorName "Nutanix Disk Health - $diskName" -MonitorKind 'Active' -Endpoint $diskStatsUrl -JsonPath "['disk_status']" -Value $diskStateProbe.Value -Status 'Created' -Reason ''
                }
                else {
                    Add-NxPopulationLog -EntityType 'Disk' -EntityName $diskName -MonitorName "Nutanix Disk Health - $diskName" -MonitorKind 'Active' -Endpoint $diskStatsUrl -JsonPath "['disk_status']" -Value '' -Status 'Skipped' -Reason $diskStateProbe.Reason
                }

                $diskV4StatsEndpoint = "/api/clustermgmt/v4.1/stats/disks/${diskExtId}"
                $diskV2Endpoint = "/api/nutanix/v2.0/disks/${diskExtId}"
                $diskUsageProbe = Resolve-NxMonitorValue -Endpoint $diskV4StatsEndpoint -Candidates @(
                    @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $diskV4StatsEndpoint -Select 'diskUsageBytes,storageUsageBytes,usageBytes' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.diskUsageBytes.value[0]'; Segments = @('data', 'diskUsageBytes', 'value', '0') },
                    @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $diskV4StatsEndpoint -Select 'diskUsageBytes,storageUsageBytes,usageBytes' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.storageUsageBytes.value[0]'; Segments = @('data', 'storageUsageBytes', 'value', '0') },
                    @{ Endpoint = $diskV2Endpoint; JsonPath = "$.usage_stats['storage.usage_bytes']"; Segments = @('usage_stats', 'storage.usage_bytes') }
                )
                if ($diskUsageProbe.Valid) {
                    $items += New-DiscoveredItem `
                        -Name "Disk Usage bytes - $diskName (nutanix)" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                = $diskUsageProbe.Endpoint
                            RestApiJsonPath           = $diskUsageProbe.JsonPath
                            RestApiHttpMethod         = 'GET'
                            RestApiHttpTimeoutMs      = '15000'
                            RestApiUseAnonymousAccess = '0'
                            _MetricName               = 'disk_usage_bytes'
                            _MetricDisplayName        = 'Disk Usage (bytes)'
                        } `
                        -UniqueKey "Nutanix:${clusterExtId}:disk:${diskExtId}:perf:usagebytes" `
                        -Attributes $diskAttrs `
                        -Tags @('nutanix', 'disk', $diskName, 'usage')
                    Add-NxPopulationLog -EntityType 'Disk' -EntityName $diskName -MonitorName "Disk Usage bytes - $diskName (nutanix)" -MonitorKind 'Performance' -Endpoint $diskUsageProbe.Endpoint -JsonPath $diskUsageProbe.JsonPath -Value $diskUsageProbe.Value -Status 'Created' -Reason ''
                }
                else {
                    Add-NxPopulationLog -EntityType 'Disk' -EntityName $diskName -MonitorName "Disk Usage bytes - $diskName (nutanix)" -MonitorKind 'Performance' -Endpoint $diskV4StatsEndpoint -JsonPath "$.usage_stats['storage.usage_bytes']" -Value '' -Status 'Skipped' -Reason $diskUsageProbe.Reason
                }

                $diskFreeProbe = Resolve-NxMonitorValue -Endpoint $diskV4StatsEndpoint -Candidates @(
                    @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $diskV4StatsEndpoint -Select 'diskFreeBytes,storageFreeBytes,freeBytes' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.diskFreeBytes.value[0]'; Segments = @('data', 'diskFreeBytes', 'value', '0') },
                    @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $diskV4StatsEndpoint -Select 'diskFreeBytes,storageFreeBytes,freeBytes' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.storageFreeBytes.value[0]'; Segments = @('data', 'storageFreeBytes', 'value', '0') },
                    @{ Endpoint = $diskV2Endpoint; JsonPath = "$.usage_stats['storage.free_bytes']"; Segments = @('usage_stats', 'storage.free_bytes') }
                )
                if ($diskFreeProbe.Valid) {
                    $items += New-DiscoveredItem `
                        -Name "Disk Free bytes - $diskName (nutanix)" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                = $diskFreeProbe.Endpoint
                            RestApiJsonPath           = $diskFreeProbe.JsonPath
                            RestApiHttpMethod         = 'GET'
                            RestApiHttpTimeoutMs      = '15000'
                            RestApiUseAnonymousAccess = '0'
                            _MetricName               = 'disk_free_bytes'
                            _MetricDisplayName        = 'Disk Free (bytes)'
                        } `
                        -UniqueKey "Nutanix:${clusterExtId}:disk:${diskExtId}:perf:freebytes" `
                        -Attributes $diskAttrs `
                        -Tags @('nutanix', 'disk', $diskName, 'free')
                    Add-NxPopulationLog -EntityType 'Disk' -EntityName $diskName -MonitorName "Disk Free bytes - $diskName (nutanix)" -MonitorKind 'Performance' -Endpoint $diskFreeProbe.Endpoint -JsonPath $diskFreeProbe.JsonPath -Value $diskFreeProbe.Value -Status 'Created' -Reason ''
                }
                else {
                    Add-NxPopulationLog -EntityType 'Disk' -EntityName $diskName -MonitorName "Disk Free bytes - $diskName (nutanix)" -MonitorKind 'Performance' -Endpoint $diskV4StatsEndpoint -JsonPath "$.usage_stats['storage.free_bytes']" -Value '' -Status 'Skipped' -Reason $diskFreeProbe.Reason
                }
            }

            $containerResult = Get-NutanixEntityList -Endpoints @(
                '/api/clustermgmt/v4.1/config/storage-containers',
                '/api/nutanix/v2.0/storage_containers',
                '/api/nutanix/v2.0/storage_containers/',
                @{ Endpoint = '/api/nutanix/v3/storage_containers/list'; Method = 'POST'; Body = '{"kind":"storage_container","length":500,"offset":0}' }
            )
            $containers = @($containerResult.List)
            $containerEndpointUsed = $containerResult.Endpoint
            foreach ($container in $containers) {
                $containerExtId = Get-NxFirst -Object $container -Paths @('extId', 'storage_container_uuid', 'uuid', 'metadata.uuid') -Default ''
                if (-not $containerExtId) { continue }

                $containerName = Get-NxFirst -Object $container -Paths @('name', 'status.name') -Default "StorageContainer-$containerExtId"
                $containerUsesV4 = $containerEndpointUsed -and ($containerEndpointUsed -like '/api/clustermgmt/*')
                $containerUsesV3 = $containerEndpointUsed -and ($containerEndpointUsed -like '/api/nutanix/v3/*')
                if ($containerUsesV4) {
                    $containerStatsUrl = "${baseUri}/api/clustermgmt/v4.1/stats/storage-containers/${containerExtId}"
                }
                elseif ($containerUsesV3) {
                    $containerStatsUrl = "${baseUri}/api/nutanix/v3/storage_containers/list"
                }
                else {
                    $containerStatsUrl = "${baseUri}/api/nutanix/v2.0/storage_containers/${containerExtId}"
                }

                $containerAttrs = @{
                    'DiscoveryHelper.Nutanix'     = 'true'
                    'Nutanix.DeviceType'          = 'StorageContainer'
                    'Nutanix.ClusterName'         = $clusterName
                    'Nutanix.ClusterExtId'        = $clusterExtId
                    'Nutanix.StorageContainerName' = $containerName
                    'Nutanix.StorageContainerExtId' = $containerExtId
                    'Nutanix.IPAddress'           = '0.0.0.0'
                    'Nutanix.ApiFamily'           = if ($containerUsesV4) { 'v4' } elseif ($containerUsesV3) { 'v3' } else { 'v2' }
                    'Vendor'                      = 'Nutanix'
                }

                $containerHealthProbe = Resolve-NxMonitorValue -Endpoint $containerStatsUrl -Response $container -Candidates @(
                    @{ JsonPath = "['marked_for_removal']"; Segments = @('marked_for_removal') }
                )
                Add-NxPopulationLog -EntityType 'StorageContainer' -EntityName $containerName -MonitorName 'EntityPopulate' -MonitorKind 'Info' -Endpoint $containerStatsUrl -JsonPath "['marked_for_removal']" -Value $containerHealthProbe.Value -Status 'Captured' -Reason ''
                if ($containerHealthProbe.Valid) {
                    $containerCompare = New-NxStringDoesNotContainComparison -JsonPathQuery "['marked_for_removal']" -ExpectedValue 'False'
                    $items += New-DiscoveredItem `
                        -Name "Nutanix Storage Container Health - $containerName" `
                        -ItemType 'ActiveMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                    = $containerStatsUrl
                            RestApiMethod                 = 'GET'
                            RestApiTimeoutMs              = 15000
                            RestApiUseAnonymous           = '0'
                            RestApiDownIfResponseCodeIsIn = '[401,403,404,500,502,503]'
                            RestApiComparisonList         = $containerCompare
                        } `
                        -UniqueKey "Nutanix:${clusterExtId}:container:${containerExtId}:active:health" `
                        -Attributes $containerAttrs `
                        -Tags @('nutanix', 'storage-container', $containerName)
                    Add-NxPopulationLog -EntityType 'StorageContainer' -EntityName $containerName -MonitorName "Nutanix Storage Container Health - $containerName" -MonitorKind 'Active' -Endpoint $containerStatsUrl -JsonPath "['marked_for_removal']" -Value $containerHealthProbe.Value -Status 'Created' -Reason ''
                }
                else {
                    Add-NxPopulationLog -EntityType 'StorageContainer' -EntityName $containerName -MonitorName "Nutanix Storage Container Health - $containerName" -MonitorKind 'Active' -Endpoint $containerStatsUrl -JsonPath "['marked_for_removal']" -Value '' -Status 'Skipped' -Reason $containerHealthProbe.Reason
                }

                $containerV4StatsEndpoint = "/api/clustermgmt/v4.1/stats/storage-containers/${containerExtId}"
                $containerV2Endpoint = "/api/nutanix/v2.0/storage_containers/${containerExtId}"
                $containerUsageProbe = Resolve-NxMonitorValue -Endpoint $containerV4StatsEndpoint -Candidates @(
                    @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $containerV4StatsEndpoint -Select 'storageUsageBytes,usageBytes' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.storageUsageBytes.value[0]'; Segments = @('data', 'storageUsageBytes', 'value', '0') },
                    @{ Endpoint = $containerV2Endpoint; JsonPath = "$.usage_stats['storage.usage_bytes']"; Segments = @('usage_stats', 'storage.usage_bytes') }
                )
                if ($containerUsageProbe.Valid) {
                    $items += New-DiscoveredItem `
                        -Name "Storage Container Usage bytes - $containerName (nutanix)" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                = $containerUsageProbe.Endpoint
                            RestApiJsonPath           = $containerUsageProbe.JsonPath
                            RestApiHttpMethod         = 'GET'
                            RestApiHttpTimeoutMs      = '15000'
                            RestApiUseAnonymousAccess = '0'
                            _MetricName               = 'storage_container_usage_bytes'
                            _MetricDisplayName        = 'Storage Container Usage (bytes)'
                        } `
                        -UniqueKey "Nutanix:${clusterExtId}:container:${containerExtId}:perf:usage" `
                        -Attributes $containerAttrs `
                        -Tags @('nutanix', 'storage-container', $containerName, 'usage')
                    Add-NxPopulationLog -EntityType 'StorageContainer' -EntityName $containerName -MonitorName "Storage Container Usage bytes - $containerName (nutanix)" -MonitorKind 'Performance' -Endpoint $containerUsageProbe.Endpoint -JsonPath $containerUsageProbe.JsonPath -Value $containerUsageProbe.Value -Status 'Created' -Reason ''
                }
                else {
                    Add-NxPopulationLog -EntityType 'StorageContainer' -EntityName $containerName -MonitorName "Storage Container Usage bytes - $containerName (nutanix)" -MonitorKind 'Performance' -Endpoint $containerV4StatsEndpoint -JsonPath "$.usage_stats['storage.usage_bytes']" -Value '' -Status 'Skipped' -Reason $containerUsageProbe.Reason
                }

                $containerFreeProbe = Resolve-NxMonitorValue -Endpoint $containerV4StatsEndpoint -Candidates @(
                    @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $containerV4StatsEndpoint -Select 'storageFreeBytes,freeBytes' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.storageFreeBytes.value[0]'; Segments = @('data', 'storageFreeBytes', 'value', '0') },
                    @{ Endpoint = $containerV2Endpoint; JsonPath = "$.usage_stats['storage.free_bytes']"; Segments = @('usage_stats', 'storage.free_bytes') }
                )
                if ($containerFreeProbe.Valid) {
                    $items += New-DiscoveredItem `
                        -Name "Storage Container Free bytes - $containerName (nutanix)" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams @{
                            RestApiUrl                = $containerFreeProbe.Endpoint
                            RestApiJsonPath           = $containerFreeProbe.JsonPath
                            RestApiHttpMethod         = 'GET'
                            RestApiHttpTimeoutMs      = '15000'
                            RestApiUseAnonymousAccess = '0'
                            _MetricName               = 'storage_container_free_bytes'
                            _MetricDisplayName        = 'Storage Container Free (bytes)'
                        } `
                        -UniqueKey "Nutanix:${clusterExtId}:container:${containerExtId}:perf:free" `
                        -Attributes $containerAttrs `
                        -Tags @('nutanix', 'storage-container', $containerName, 'free')
                    Add-NxPopulationLog -EntityType 'StorageContainer' -EntityName $containerName -MonitorName "Storage Container Free bytes - $containerName (nutanix)" -MonitorKind 'Performance' -Endpoint $containerFreeProbe.Endpoint -JsonPath $containerFreeProbe.JsonPath -Value $containerFreeProbe.Value -Status 'Created' -Reason ''
                }
                else {
                    Add-NxPopulationLog -EntityType 'StorageContainer' -EntityName $containerName -MonitorName "Storage Container Free bytes - $containerName (nutanix)" -MonitorKind 'Performance' -Endpoint $containerV4StatsEndpoint -JsonPath "$.usage_stats['storage.free_bytes']" -Value '' -Status 'Skipped' -Reason $containerFreeProbe.Reason
                }
            }
        }

        # --- VMs (required endpoints) ---
        # /api/vmm/v4.1/ahv/config/vms
        # /api/vmm/v4.1/ahv/stats/vms
        # /api/vmm/v4.1/ahv/stats/vms/{extId}
        $vmEndpointCandidates = @(
            '/api/vmm/v4.1/ahv/config/vms',
            '/api/nutanix/v2.0/vms?include_vm_nic_config=true',
            '/api/nutanix/v2.0/vms/?include_vm_nic_config=true&include_vm_disk_config=true',
            '/api/nutanix/v2.0/vms/'
        )

        foreach ($c in @($clusters)) {
            $cProxy = Get-NxFirst -Object $c -Paths @('cluster_uuid', 'extId', 'uuid', 'metadata.uuid') -Default ''
            if ($cProxy) {
                $vmEndpointCandidates += "/api/nutanix/v2.0/vms/?include_vm_nic_config=true&proxyClusterUuid=${cProxy}"
                $vmEndpointCandidates += "/api/nutanix/v2.0/vms/?include_vm_nic_config=true&include_vm_disk_config=true&proxyClusterUuid=${cProxy}"
            }
        }

        foreach ($proxy in @($clusterUuidCandidates.Keys)) {
            if (-not $proxy) { continue }
            $vmEndpointCandidates += "/api/nutanix/v2.0/vms/?include_vm_nic_config=true&proxyClusterUuid=${proxy}"
            $vmEndpointCandidates += "/api/nutanix/v2.0/vms/?include_vm_nic_config=true&include_vm_disk_config=true&proxyClusterUuid=${proxy}"
        }

        $vmEndpointCandidates += @{ Endpoint = '/api/nutanix/v3/vms/list'; Method = 'POST'; Body = '{"kind":"vm","length":1000,"offset":0}' }

        $vmResult = Get-NutanixEntityList -Endpoints $vmEndpointCandidates
        $vmCfg = @($vmResult.List)
        $vmEndpointUsed = $vmResult.Endpoint
        $vmProxyClusterUuid = ''
        if ($vmEndpointUsed -match 'proxyClusterUuid=([^&]+)') {
            $vmProxyClusterUuid = [System.Uri]::UnescapeDataString($Matches[1])
        }

        Write-Host "  Found $($vmCfg.Count) VM object(s)" -ForegroundColor DarkGray

        foreach ($vm in $vmCfg) {
            $vmExtId = Get-NxFirst -Object $vm -Paths @('extId', 'uuid', 'metadata.uuid') -Default ''
            if (-not $vmExtId) { continue }

            $vmName = Get-NxFirst -Object $vm -Paths @('name', 'status.name', 'spec.name') -Default "VM-$vmExtId"
            $vmState = Get-NxFirst -Object $vm -Paths @('powerState', 'power_state', 'status.powerState') -Default 'unknown'
            $vmIp = Get-NxVmIp -Vm $vm
            if (-not $vmIp) { $vmIp = $hostTarget }
            $vmClusterName = Get-NxFirst -Object $vm -Paths @('clusterName', 'cluster_name', 'status.clusterReference.name', 'cluster.name') -Default $hostTarget

            $vmUsesV4 = $vmEndpointUsed -and ($vmEndpointUsed -like '/api/vmm/*')
            $vmUsesV3 = $vmEndpointUsed -and ($vmEndpointUsed -like '/api/nutanix/v3/*')
            $vmHealthUrl = ''
            if ($vmUsesV4) {
                $vmHealthUrl = "${baseUri}/api/vmm/v4.1/ahv/config/vms/${vmExtId}"
            }
            elseif ($vmUsesV3) {
                # v3 list endpoints are not stable single-object monitor targets.
                $vmHealthUrl = "${baseUri}/api/nutanix/v3/vms/list"
            }
            else {
                $vmHealthUrl = "${baseUri}/api/nutanix/v2.0/vms/${vmExtId}"
                if ($vmProxyClusterUuid) {
                    $vmHealthUrl = "${vmHealthUrl}?proxyClusterUuid=${vmProxyClusterUuid}"
                }

            }

            $vmDetail = $null
            try { $vmDetail = Invoke-NutanixREST -Endpoint $vmHealthUrl -Method 'GET' } catch { }

            $vmPower = Get-NxFirst -Object $vm -Paths @('powerState', 'power_state', 'status.powerState') -Default 'unknown'
            $vmHostName = Get-NxFirst -Object $vm -Paths @('hostName', 'host_name', 'status.hostReference.name') -Default ''

            $vmAttrs = @{
                'DiscoveryHelper.Nutanix' = 'true'
                'Nutanix.DeviceType'      = 'VM'
                'Nutanix.ClusterName'     = $vmClusterName
                'Nutanix.VMName'          = $vmName
                'Nutanix.VMState'         = $vmState
                'Nutanix.VMPowerState'    = $vmPower
                'Nutanix.VMUuid'          = $vmExtId
                'Nutanix.VMExtId'         = $vmExtId
                'Nutanix.VMHostName'      = $vmHostName
                'Nutanix.VMIP'            = $vmIp
                'Nutanix.IPAddress'       = $vmIp
                'Nutanix.ApiFamily'       = if ($vmUsesV4) { 'v4' } elseif ($vmUsesV3) { 'v3' } else { 'v2' }
                'Vendor'                  = 'Nutanix'
            }

            $vmPowerProbe = Resolve-NxMonitorValue -Endpoint $vmHealthUrl -Response $vmDetail -Candidates @(
                @{ JsonPath = "['power_state']"; Segments = @('power_state') },
                @{ JsonPath = "['powerState']"; Segments = @('powerState') }
            )
            Add-NxPopulationLog -EntityType 'VM' -EntityName $vmName -MonitorName 'EntityPopulate' -MonitorKind 'Info' -Endpoint $vmHealthUrl -JsonPath "['power_state']" -Value $vmPowerProbe.Value -Status 'Captured' -Reason ''
            if ($vmPowerProbe.Valid) {
                $vmCompare = New-NxStringDoesNotContainComparison -JsonPathQuery "['power_state']" -ExpectedValue 'on'
                $items += New-DiscoveredItem `
                    -Name "Nutanix VM Health - $vmName" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams @{
                        RestApiUrl                    = $vmHealthUrl
                        RestApiMethod                 = 'GET'
                        RestApiTimeoutMs              = 15000
                        RestApiUseAnonymous           = '0'
                        RestApiDownIfResponseCodeIsIn = '[401,403,404,500,502,503]'
                        RestApiComparisonList         = $vmCompare
                    } `
                    -UniqueKey "Nutanix:vm:${vmExtId}:active:health" `
                    -Attributes $vmAttrs `
                    -Tags @('nutanix', 'vm', $vmName)
                Add-NxPopulationLog -EntityType 'VM' -EntityName $vmName -MonitorName "Nutanix VM Health - $vmName" -MonitorKind 'Active' -Endpoint $vmHealthUrl -JsonPath "['power_state']" -Value $vmPowerProbe.Value -Status 'Created' -Reason ''
            }
            else {
                Add-NxPopulationLog -EntityType 'VM' -EntityName $vmName -MonitorName "Nutanix VM Health - $vmName" -MonitorKind 'Active' -Endpoint $vmHealthUrl -JsonPath "['power_state']" -Value '' -Status 'Skipped' -Reason $vmPowerProbe.Reason
            }

            $vmV4StatsEndpoint = "/api/vmm/v4.1/ahv/stats/vms/${vmExtId}"
            $vmV2StatsEndpoint = "/api/nutanix/v2.0/vms/${vmExtId}/stats/"
            $vmV2DetailEndpoint = "/api/nutanix/v2.0/vms/${vmExtId}"
            if ($vmProxyClusterUuid) {
                $vmV2StatsEndpoint = "${vmV2StatsEndpoint}?proxyClusterUuid=${vmProxyClusterUuid}"
                $vmV2DetailEndpoint = "${vmV2DetailEndpoint}?proxyClusterUuid=${vmProxyClusterUuid}"
            }

            $vmCpuProbe = Resolve-NxMonitorValue -Endpoint $vmV4StatsEndpoint -Candidates @(
                @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $vmV4StatsEndpoint -Select 'stats,cpuUsagePpm,hypervisorCpuUsagePpm,hypervisor_cpu_usage_ppm' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.cpuUsagePpm.value[0]'; Segments = @('data', 'cpuUsagePpm', 'value', '0') },
                @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $vmV4StatsEndpoint -Select 'stats,cpuUsagePpm,hypervisorCpuUsagePpm,hypervisor_cpu_usage_ppm' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.hypervisorCpuUsagePpm.value[0]'; Segments = @('data', 'hypervisorCpuUsagePpm', 'value', '0') },
                @{ Endpoint = $vmV2StatsEndpoint; JsonPath = '$.stats_specific_responses[0].values[0]'; Segments = @('stats_specific_responses', '0', 'values', '0') },
                @{ Endpoint = $vmV2DetailEndpoint; JsonPath = '$.stats.hypervisor_cpu_usage_ppm'; Segments = @('stats', 'hypervisor_cpu_usage_ppm') },
                @{ Endpoint = $vmV2DetailEndpoint; JsonPath = '$.hypervisor_cpu_usage_ppm'; Segments = @('hypervisor_cpu_usage_ppm') }
            )
            if ($vmCpuProbe.Valid) {
                $items += New-DiscoveredItem `
                    -Name "CPU Usage % - $vmName (nutanix)" `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams @{
                        RestApiUrl                = $vmCpuProbe.Endpoint
                        RestApiJsonPath           = $vmCpuProbe.JsonPath
                        RestApiHttpMethod         = 'GET'
                        RestApiHttpTimeoutMs      = '15000'
                        RestApiUseAnonymousAccess = '0'
                        _MetricName               = 'cpu_usage_ppm'
                        _MetricDisplayName        = 'CPU Usage (ppm)'
                    } `
                    -UniqueKey "Nutanix:vm:${vmExtId}:perf:cpu" `
                    -Attributes $vmAttrs `
                    -Tags @('nutanix', 'vm', $vmName, 'cpu')
                Add-NxPopulationLog -EntityType 'VM' -EntityName $vmName -MonitorName "CPU Usage % - $vmName (nutanix)" -MonitorKind 'Performance' -Endpoint $vmCpuProbe.Endpoint -JsonPath $vmCpuProbe.JsonPath -Value $vmCpuProbe.Value -Status 'Created' -Reason ''
            }
            else {
                Add-NxPopulationLog -EntityType 'VM' -EntityName $vmName -MonitorName "CPU Usage % - $vmName (nutanix)" -MonitorKind 'Performance' -Endpoint $vmV4StatsEndpoint -JsonPath '' -Value '' -Status 'Skipped' -Reason $vmCpuProbe.Reason
                Write-Verbose "Skipping VM CPU monitor for '$vmName' because no compatible stats JSONPath was found."
            }

            $vmMemProbe = Resolve-NxMonitorValue -Endpoint $vmV4StatsEndpoint -Candidates @(
                @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $vmV4StatsEndpoint -Select 'stats,memoryUsagePpm,hypervisorMemoryUsagePpm,hypervisor_memory_usage_ppm' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.memoryUsagePpm.value[0]'; Segments = @('data', 'memoryUsagePpm', 'value', '0') },
                @{ Endpoint = (New-NxStatsQueryEndpoint -BaseEndpoint $vmV4StatsEndpoint -Select 'stats,memoryUsagePpm,hypervisorMemoryUsagePpm,hypervisor_memory_usage_ppm' -StatType 'LAST' -SamplingInterval 30); JsonPath = '$.data.hypervisorMemoryUsagePpm.value[0]'; Segments = @('data', 'hypervisorMemoryUsagePpm', 'value', '0') },
                @{ Endpoint = $vmV2StatsEndpoint; JsonPath = '$.stats_specific_responses[0].values[0]'; Segments = @('stats_specific_responses', '0', 'values', '0') },
                @{ Endpoint = $vmV2DetailEndpoint; JsonPath = '$.stats.hypervisor_memory_usage_ppm'; Segments = @('stats', 'hypervisor_memory_usage_ppm') },
                @{ Endpoint = $vmV2DetailEndpoint; JsonPath = '$.hypervisor_memory_usage_ppm'; Segments = @('hypervisor_memory_usage_ppm') }
            )
            if ($vmMemProbe.Valid) {
                $items += New-DiscoveredItem `
                    -Name "Memory Usage % - $vmName (nutanix)" `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams @{
                        RestApiUrl                = $vmMemProbe.Endpoint
                        RestApiJsonPath           = $vmMemProbe.JsonPath
                        RestApiHttpMethod         = 'GET'
                        RestApiHttpTimeoutMs      = '15000'
                        RestApiUseAnonymousAccess = '0'
                        _MetricName               = 'memory_usage_ppm'
                        _MetricDisplayName        = 'Memory Usage (ppm)'
                    } `
                    -UniqueKey "Nutanix:vm:${vmExtId}:perf:memory" `
                    -Attributes $vmAttrs `
                    -Tags @('nutanix', 'vm', $vmName, 'memory')
                Add-NxPopulationLog -EntityType 'VM' -EntityName $vmName -MonitorName "Memory Usage % - $vmName (nutanix)" -MonitorKind 'Performance' -Endpoint $vmMemProbe.Endpoint -JsonPath $vmMemProbe.JsonPath -Value $vmMemProbe.Value -Status 'Created' -Reason ''
            }
            else {
                Add-NxPopulationLog -EntityType 'VM' -EntityName $vmName -MonitorName "Memory Usage % - $vmName (nutanix)" -MonitorKind 'Performance' -Endpoint $vmV4StatsEndpoint -JsonPath '' -Value '' -Status 'Skipped' -Reason $vmMemProbe.Reason
                Write-Verbose "Skipping VM memory monitor for '$vmName' because no compatible stats JSONPath was found."
            }
        }

        $global:NutanixDiscoveryLastPopulationLog = [object[]]($apiPopulationLog.ToArray())
        $global:NutanixDiscoveryLastApiPathLog = [object[]]($apiPathLog.ToArray())
        Update-NutanixInventoryCompleteness
        return $items
    }

# SIG # Begin signature block
# MIImYwYJKoZIhvcNAQcCoIImVDCCJlACAQExCzAJBgUrDgMCGgUAMGkGCisGAQQB
# gjcCAQSgWzBZMDQGCisGAQQBgjcCAR4wJgIDAQAABBAfzDtgWUsITrck0sYpfvNR
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQUgnv32ytvf4ljxqELNiLE7zo8
# 64Cggh+aMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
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
# gjcCARUwIwYJKoZIhvcNAQkEMRYEFC+dseq6qTVsXebrJVHgAH+jrDUWMA0GCSqG
# SIb3DQEBAQUABIICANGtGBEb0OMVou26G1ZPcA0APEp3pSIstVHsAzRfMGsI7nfT
# abwRCprYEJ/rhUXplX3UcDuKzgD+2PMErgpAfP1XepmW4JBPr8YJ2UqhVfC6mauJ
# eASm65R1ixX7Pg+SrropcRPHPPnOIJwUo55OJYKyVORjlyN+Y9ccAh57fR2AXk5y
# HhwyDJKS3kD8A1E+pG7iPkfdVgkRMleQCM1gG0DW2BGZhqoFGVQjYeFCueDqTPkQ
# g7QsxmNFXVIgoKdtp9BfJ9XsYoES8xh0bFwMKZNpOGH4hypcdjfASTYqwORTYSgj
# dddRY05qhBPyia1kERShXI6mEVKO89VW4SJfQe1HEdLTyPupbS7/p/Kr1iG2duu/
# Ovr3aNGDtzy/Q2tev5COuMroAm+/nczOJYmy99GE7NJ/Cp3RJUA7AIaMtpjySFrv
# 4ZsmmXvLErtPZnODRacvnL5sHy8t2nSFlZ8bqT8MJPTyDpjiHNgvlyWwUxcQLkWM
# sSpkVF6oZlUvz2L7M1TIHqeL76x0/b1cXL+xDqRPB1HffRVU1od27kmUmPFLZHbJ
# Hq10z0g4MKvp40KDKDJA2Ma47/G1K+Z0n8QShyDDu2P0h6WYJoOO4JvBHFpD7kcX
# 475TaQDDjaBOwI1AQM4jUqBewuILxiHuaqvDfPmpbK1ztabzSA9ADlQF53IioYID
# JjCCAyIGCSqGSIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+
# RU7bww+P+ZIYNTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG
# 9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTEyMzIxMzMyMFowLwYJKoZIhvcNAQkE
# MSIEIOjIq1nAkKlcSyypbxjFiUsGfI21uKi0At+6aZrPZhZjMA0GCSqGSIb3DQEB
# AQUABIICAEUM42SR87idOSuJG0k9DDZ8zNRoSZWNLe1MCH6VhwlZT29riPszZ5cF
# bx3l2knDMcVSlriB76X3TIZKn8aG5z4PdENhVFCC2ckESfz7irZ7SpEZmtVoWNPN
# mkfbWp0PDZgyNdKZlKaVReJTP0WqdQjLyz1tVQDcUQnAU2SPKMzWdaKZ7JXD6wlJ
# 0UXVB7ChnLV0HvW5D0Y1HzyePvcEV+xcILBgzeJYZ7lhEnzMUnsqelr09ctKF1Rg
# 4V5osDvOj848WBr3p5py0FTvUE359yygMUoL/YwCkNpREs/ZfZHD3rY04QDq8UU7
# zcXrly3HOLemr9If/LrUA92xon++0Fc0NUTOaNJy21rQipSkz3weTUTi6Xtaw84H
# vVocPqfIx6pfz22aBZSlL+/edaI84YYnAHsgv1mLo59fsxDvKheKUJ5CUIy/6t6q
# bRuOuti0iFLMHad6ozkyddFFQmsttuQKlqtdWLTWg4v0/sCUZVYJM07Qrlgo89Lw
# z/mvU1ecqpP5gOAB3QFcaUVn9PrmdtvLdSBiGFg5xbmLmdG0eg4cxhoml8dWY435
# FWOKL4LT+9BzNt+i4tBXfMivzs5ZyAfZdYYdIhPm7nkWd2r7EKebSfCVbnhTykbb
# XvlMi16XvqUcKJYrd/resX3GdgeXFHGo20SGkUn3QPro3snPcBRc
# SIG # End signature block
