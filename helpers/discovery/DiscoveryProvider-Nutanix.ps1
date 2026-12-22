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
    -IgnoreCertErrors $false `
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
                $pinnedCertificateSha256 = [string]$ctx.PinnedCertificateSha256
                $response = if ($pinnedCertificateSha256) {
                    Invoke-WUGPinnedHttpRequest -Uri $Uri -Method $Method -Headers $(if ($Headers) { $Headers } elseif ($WebSession) { @{} } else { $null }) -Body $(if ($Body) { $Body } else { $null }) -CertificatePin $pinnedCertificateSha256
                } else {
                    Invoke-RestMethod @params
                }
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
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAHaBitRSouD56t
# RNJTytpj2FFkuMARwRHMDDStmtMmnaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBC
# BbVGmE6vc+Xc/NnPUFIjTlktLLS12J5VATfKAruuhjANBgkqhkiG9w0BAQEFAASC
# AgCOvsVB0xa0Vj87RnXwC1BVqxmbQ8McNYu5aIWOB1liL5fTJ4hrkLlpiDOLd3FN
# Bsp6M0nqkMCTTKKORJmZXf177hpFXDWU13dyeZ2nx9+dZ5jRqkQg0zZxdKfVPagG
# 43b1+ChWqNaPdwgCDWGnXPg5qEPH6vGI5C8mVuoZs6TNySJ5F2N+YcKBBO4Sowv9
# 77rz6KIJQfYYJyM4EiwrNf3h4xofdwFBwnqQXZhT7xtItFcXbeez/6C65U4pYSqL
# /tFfIVCQQSGbJ6BxFYWaxo2jNIGImsUmyZfFuaPBYpiLEgkuM3jPS1iX94mNHlcL
# kmyEPP6vqvUy50OJAaAyS8XLTESSXGGZXf8eec0q9af8iYGnr02TllHfCxFgdN/V
# hLvb6CG515CLU+tXinVrCbLx5JpxILMRV0E5ZUUmBne6ua5cHOq321i6WXXMnc/o
# Pgb7hks/mC0SRVQM7wlzK7eFc747xgugujv0euheSCcmUiF237E6Jhd+mK2A5bez
# K/ST4KVt3oSx4JOsAc+8Mi0FlqEa0Qa0ipEbr+NNwlZQGrKhm/7J0jEHzijKMo9d
# 2MbHnJvDRNmSsjEpGDjp3ak+Z+wYj+PDutLuiHK3d4uYFQ2cRxW1wlD8DppadLDy
# ybQEBA/5ZpR3IMU7MYCbpqFjpsnfEqq3QXp9sHlHSOdJfKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjIxNDQyMTFaMC8GCSqGSIb3DQEJBDEiBCBpDALb1N7Z
# WVtsBe9jWGdsxzk20ceil0lj3PkNk8H0SDANBgkqhkiG9w0BAQEFAASCAgCQyV0N
# +pbQTRS1Q/Ljv3zmR4LUd4ys+xemzmjFdQ+e9fRdZ+8keOSE4la+4TOpmbBzXooS
# GvSjyAao1tf1syPwfGKJMC4IMChqCNBgqoOAym5HaUzVH8AflgnIyrnkJ7LHWRf8
# OjWAjs2YU1twMKlDIjULQfiLt4d0I5B2Kuikx62FyLB4uu9p7LV811OmRFyc0wBS
# J2f/FnAEeD/Eg97+ZxV2ubMIhP/8pA6xnNNzKSGIBykLa9ksd7k1Kp3jSdI5vPJo
# yH06SyiIYUL5IyJxCYSemworP7+y4+I88HxQBScoaSb9vN6bbwXC3MKxYbJK/AxX
# UDz3OGYRoz/XutMJqF19ChYiQ5Wx57zIAufpYNzBUoFjXlURYhtTPmw2dKhraX+2
# 0DVs8gsp5f2ZtJZXMEQZPb1ccgCXJWElp6C0Ox+MRLC6KuFGgwEjUwwX7dPSu/kW
# f75VmOZCyPwotYLLfMPlV7+Sut4ivwxzyDJrFJ7fWkf3NQsdkzOjY4gt9laDZZe6
# qHjLFxEcyvagkyng5Ric1qX+q7CzdA9aEdyY0EHVkPkZVSnPYW8ZI2rCk1t5xxPy
# mBBLLTkKWlsNUhLe5SqBvyR7K3B766fnpeqrCQetR7DkKr1WpznVpUmkawGxDML2
# EG2fh/gyTTEWdq6wnV39DrVS+kFIQ0Lqvtmujw==
# SIG # End signature block
