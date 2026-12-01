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
                -UniqueKey "GCP:${project}:fwd:${fwdName}:active:health" `
                -Attributes $fwdAttrs `
                -Tags @('gcp', 'loadbalancer', $fwdName, $fwdRegion)
        }

        return $items
    }

# SIG # Begin signature block
# MIImYwYJKoZIhvcNAQcCoIImVDCCJlACAQExCzAJBgUrDgMCGgUAMGkGCisGAQQB
# gjcCAQSgWzBZMDQGCisGAQQBgjcCAR4wJgIDAQAABBAfzDtgWUsITrck0sYpfvNR
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQU2QqdDPcrvM1pSf63LArY3Bis
# PWOggh+aMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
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
# gjcCARUwIwYJKoZIhvcNAQkEMRYEFKpGX+dVPoknzExK1r/hLoUIRtPqMA0GCSqG
# SIb3DQEBAQUABIICAOT/Gx7vi8R0SbV7GR1fTd5QKL7i6HXhqrclbC6KuoTS6CcY
# 65FZ2FDV94GqvQUuQvD8Th7eoOSd/Ml7CyWqkJUnzlYwMfKfQU5MEujCYGquUwKC
# N75heWuaSMRSkzwBswZczIkhghWaV+ZnCEdZ/2mCrYbMZRgPV1FcraEWe6zAtNGT
# 9LFesjGK7WXAwNUUVvUqhSesD9BBg1mxTruU6d62WRv/Azd9ug5P+CZTNg4RPAus
# bar0NH4LID8/jUUtRxgZxB3GTPUP4K2z8IbI2opEu95Dk62vY5j1p3ba3Y7fqJpq
# Mx73+Iu80rd8HygDAt3YKXrEh6hjW2JUAABZDHq9Lq4IJEpGIjQzD+77u7AiNalY
# 5lzKvu3rxI5lNFkD/QS6YytEJBnfzmTZDzXV96StOLYyBWbgnnVyq3mefo08IIh/
# ayd4Es/KyzZQxv40LPk0U1N/nxDgds6rd0P3OZblzVxRwkgtT4f8qYdVpPos9EEG
# Qa07Dt8qAHH1XozIaNpbJbWx/m52aOpno4R7zS5RszJymxbcsnx8wv+coOdnVuon
# NihFVXDIAVDv5ujLA/VgQKBfSpldjURVrGEz9NzdjntO+FkUUp2TRFOKH0ltAUjm
# 2vLjVktPvws66vrQxI6JBycuPe+Nx8byfhByV6Bir1BleZ6uj5Bsgxi+0E49oYID
# JjCCAyIGCSqGSIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+
# RU7bww+P+ZIYNTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG
# 9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTEyMzIxMzI0OVowLwYJKoZIhvcNAQkE
# MSIEIGjPjLeFpopemTqMddj5WcLWYOJEmBc4greZpVD/ezOlMA0GCSqGSIb3DQEB
# AQUABIICAKlibIWU6QzWuRWGAPjj9yKLTd0NWbcYA9DFiEZzN3tSjs7xk1IrwlH6
# YmkyAfrFfuq0Iw6KC0WyYiP1nP+pFTGHtW3ctXpv0ahNvWP5kiQrS3ODBiN3zmp8
# kBbWBnPg5BQ1liq7jvtcyQwMUz18xvmPga/uYeXCb0Ta6p0ChiD8/r/JDIzxaC6x
# dxdA94eH7Q5OQ2FHQEqoY6Vptl83SaAm3LBhE2Lld9P9U/otBxjIwatarziY9mv0
# cIZPPoXNg0HGVLfPuBW7AgtI3ui2WTYo4VkY2K6TmMF3MfWlcGryZYhayOja5REu
# Np2Zlnw3g1fSWMOvmLsJy0aC7xCZRT1xt+9EI7jHt53jh25Se3zPl7jibKo97ULY
# Bi2+xNT8LC5udpqhJOvP0EC1oujPOeuTdW5j7q8xnWeKh9YZFWOb6N/8YeYfD941
# dzLut/f7ubPOq+D2rQvSJRaXkS5Maw3m2K/v71Lm6Mt11VsmhOBtMBP9mPL4J/aC
# fK8ZhJysELdBlMRKBjQ1ezUbZff9kb1hvQqSvzYdVsannXyyLceaH6V+97mfqbv7
# hHIw1iMrBXwAfQFx6yNVAAI0TmSiaQDPVFCkUwb/Tq8eREyLeCwd6eaOPfFBnn00
# VYcuFe1Elfbb0Vf9kGb97iOgP8c97wx/mc2azq2uWqhMMjmcmzWP
# SIG # End signature block
