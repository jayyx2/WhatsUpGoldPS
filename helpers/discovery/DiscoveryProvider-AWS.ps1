<#
.SYNOPSIS
    AWS discovery provider for infrastructure monitoring.

.DESCRIPTION
    Registers an AWS discovery provider that discovers EC2 instances,
    RDS instances, and load balancers, then builds a monitor plan
    suitable for WhatsUp Gold or standalone use.

    Two collection methods:
      [1] AWS.Tools PowerShell modules (requires AWS.Tools.EC2, etc.)
      [2] REST API direct (zero external dependencies, SigV4 signing)

    The method is selected by the caller via Credential.UseRestApi = $true/$false.

    Discovery discovers:
      - EC2 instances (IP, State, Type, Platform, VPC)
      - RDS instances (Endpoint, State, Engine, Class)
      - Elastic Load Balancers (DNS, State, Type, VPC)

    Authentication:
      AWS IAM Access Key + Secret Key stored in DPAPI vault.
      Supports multi-region discovery.

    Prerequisites:
      Module mode: AWS.Tools PowerShell modules installed
      REST mode: No external dependencies (uses SigV4 signing + Invoke-RestMethod)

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

# Ensure AWSHelpers is available
$awsHelpersPath = Join-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) '..\aws\AWSHelpers.ps1'
if (Test-Path $awsHelpersPath) {
    . $awsHelpersPath
}

# ============================================================================
# AWS Discovery Provider
# ============================================================================

Register-DiscoveryProvider -Name 'AWS' `
    -MatchAttribute 'DiscoveryHelper.AWS' `
    -AuthType 'BearerToken' `
    -DefaultPort 443 `
    -DefaultProtocol 'https' `
    -IgnoreCertErrors $false `
    -DiscoverScript {
        param($ctx)

        $items = @()
        $strict = [bool]($ctx.Options -and $ctx.Options.RequireCompletePush)

        # --- Resolve credential ---
        $accessKey = $null
        $secretKey = $null
        $region    = 'us-east-1'

        if ($ctx.Credential) {
            if ($ctx.Credential.AccessKey) {
                $accessKey = $ctx.Credential.AccessKey
                $secretKey = $ctx.Credential.SecretKey
                if ($ctx.Credential.Region) { $region = $ctx.Credential.Region }
            }
            elseif ($ctx.Credential -is [PSCredential]) {
                # Convention: Username = AccessKey, Password = SecretKey
                $accessKey = $ctx.Credential.UserName
                $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($ctx.Credential.Password)
                try { $secretKey = [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
                finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            }
        }

        if (-not $accessKey -or -not $secretKey) {
            if ($strict) { throw 'AWS: Strict discovery requires valid access-key credentials.' }
            Write-Warning "No valid AWS credential available."
            return $items
        }

        # Determine collection method
        $useRest = $false
        if ($ctx.Credential -and $ctx.Credential.UseRestApi) {
            $useRest = $ctx.Credential.UseRestApi
        }
        # Parse region from target if provided
        $targets = if ($ctx.DeviceIP -is [System.Collections.IEnumerable] -and $ctx.DeviceIP -isnot [string]) {
            @($ctx.DeviceIP)
        } else {
            @($ctx.DeviceIP)
        }
        # Targets can be region names or 'all' to scan every enabled region
        $regions = @()
        $scanAll = $false
        foreach ($t in $targets) {
            if ($t -match '^[a-z]{2}-[a-z]+-\d+$') {
                $regions += $t
            }
            elseif ($t -eq 'all') {
                $scanAll = $true
            }
        }
        if ($regions.Count -eq 0 -and -not $scanAll) { $regions = @($region) }

        # ================================================================
        # Phase 1: Authenticate and enumerate resources
        # ================================================================
        $connectRegion = if ($regions.Count -gt 0) { $regions[0] } else { $region }
        try {
            if ($useRest) {
                Connect-AWSProfileREST -AccessKey $accessKey -SecretKey $secretKey -Region $connectRegion
            }
            else {
                Connect-AWSProfile -AccessKey $accessKey -SecretKey $secretKey -Region $connectRegion
            }
            Write-Verbose "Connected to AWS region ${connectRegion}$(if ($useRest) { ' (REST)' } else { ' (Module)' })"
        }
        catch {
            if ($strict) { throw "AWS: Authentication failed for region ${connectRegion}: $_" }
            Write-Warning "Failed to connect to AWS: $_"
            return $items
        }

        # If scanning all regions, enumerate enabled regions now
        if ($scanAll) {
            Write-Verbose "Enumerating all enabled AWS regions..."
            try {
                $allRegions = if ($useRest) { Get-AWSRegionListREST } else { Get-AWSRegionList }
                $regions = @($allRegions | Select-Object -ExpandProperty RegionName | Sort-Object)
                Write-Verbose "Found $($regions.Count) enabled regions"
            }
            catch {
                if ($strict) { throw "AWS: Could not enumerate enabled regions: $_" }
                Write-Warning "Could not enumerate regions: $_. Falling back to $connectRegion"
                $regions = @($connectRegion)
            }
        }
        if ($strict -and $regions.Count -eq 0) {
            throw 'AWS: Strict inventory has no verified target regions.'
        }

        $resourceMap = @{}  # uniqueKey -> @{ ... }

        foreach ($regionName in $regions) {
            Write-Verbose "Scanning region: $regionName"

            # EC2 Instances
            try {
                $ec2s = if ($useRest) { Get-AWSEC2InstancesREST -Region $regionName } else { Get-AWSEC2Instances -Region $regionName }
                foreach ($ec2 in $ec2s) {
                    $resKey = "ec2:${regionName}:$($ec2.InstanceId)"
                    $ip = $ec2.PublicIP
                    if (-not $ip -or $ip -eq 'N/A') { $ip = $ec2.PrivateIP }
                    if ($ip -eq 'N/A') { $ip = $null }

                    $resourceMap[$resKey] = @{
                        Name     = if ($ec2.Name -and $ec2.Name -ne 'N/A') { $ec2.Name } else { $ec2.InstanceId }
                        Type     = 'EC2'
                        State    = "$($ec2.State)"
                        IP       = $ip
                        PrivateIP= "$($ec2.PrivateIP)"
                        Region   = $regionName
                        AZ       = "$($ec2.AvailabilityZone)"
                        InstType = "$($ec2.InstanceType)"
                        Platform = "$($ec2.Platform)"
                        VpcId    = "$($ec2.VpcId)"
                        InstId   = "$($ec2.InstanceId)"
                    }
                }
            }
            catch {
                if ($strict) { throw "AWS: EC2 inventory is incomplete in region ${regionName}: $_" }
                Write-Warning "Error enumerating EC2 in $regionName : $_"
            }

            # RDS Instances
            try {
                $rdss = if ($useRest) { Get-AWSRDSInstancesREST -Region $regionName } else { Get-AWSRDSInstances -Region $regionName }
                foreach ($rds in $rdss) {
                    $resKey = "rds:${regionName}:$($rds.DBInstanceIdentifier)"
                    $ip = $null
                    try {
                        if ($rds.Endpoint) {
                            $resolved = [System.Net.Dns]::GetHostAddresses($rds.Endpoint) | Select-Object -First 1
                            if ($resolved) { $ip = $resolved.IPAddressToString }
                        }
                    }
                    catch { }

                    $resourceMap[$resKey] = @{
                        Name     = "$($rds.DBInstanceIdentifier)"
                        Type     = 'RDS'
                        State    = "$($rds.DBInstanceStatus)"
                        IP       = $ip
                        PrivateIP= $null
                        Region   = $regionName
                        AZ       = "$($rds.AvailabilityZone)"
                        InstType = "$($rds.DBInstanceClass)"
                        Platform = "$($rds.Engine) $($rds.EngineVersion)"
                        VpcId    = "$($rds.VpcId)"
                        InstId   = "$($rds.DBInstanceIdentifier)"
                    }
                }
            }
            catch {
                if ($strict) { throw "AWS: RDS inventory is incomplete in region ${regionName}: $_" }
                Write-Warning "Error enumerating RDS in $regionName : $_"
            }

            # Load Balancers
            try {
                $elbs = if ($useRest) { Get-AWSLoadBalancersREST -Region $regionName } else { Get-AWSLoadBalancers -Region $regionName }
                foreach ($elb in $elbs) {
                    $resKey = "elb:${regionName}:$($elb.LoadBalancerName)"
                    $ip = $null
                    try {
                        if ($elb.DNSName) {
                            $resolved = [System.Net.Dns]::GetHostAddresses($elb.DNSName) | Select-Object -First 1
                            if ($resolved) { $ip = $resolved.IPAddressToString }
                        }
                    }
                    catch { }

                    $resourceMap[$resKey] = @{
                        Name     = "$($elb.LoadBalancerName)"
                        Type     = 'ELB'
                        State    = if ($elb.State) { "$($elb.State)" } else { 'active' }
                        IP       = $ip
                        PrivateIP= $null
                        Region   = $regionName
                        AZ       = ($elb.AvailabilityZones -join ', ')
                        InstType = "$($elb.Type)"
                        Platform = 'N/A'
                        VpcId    = "$($elb.VpcId)"
                        InstId   = "$($elb.LoadBalancerName)"
                        ARN      = "$($elb.ARN)"
                    }
                }
            }
            catch {
                if ($strict) { throw "AWS: ELB inventory is incomplete in region ${regionName}: $_" }
                Write-Warning "Error enumerating ELB in $regionName : $_"
            }
        }

        Write-Verbose "Topology: $($resourceMap.Count) resources across $($regions.Count) region(s)"

        # ================================================================
        # Phase 2: Build discovery plan
        # ================================================================

        # CloudWatch metrics per resource type
        $cwMetrics = @{
            'EC2' = @{
                Namespace = 'AWS/EC2'
                DimName   = 'InstanceId'
                Metrics   = @(
                    @{ Name = 'CPUUtilization';    Stat = 'Average' }
                    @{ Name = 'NetworkIn';         Stat = 'Average' }
                    @{ Name = 'NetworkOut';        Stat = 'Average' }
                    @{ Name = 'DiskReadOps';       Stat = 'Average' }
                    @{ Name = 'DiskWriteOps';      Stat = 'Average' }
                    @{ Name = 'StatusCheckFailed'; Stat = 'Maximum' }
                )
            }
            'RDS' = @{
                Namespace = 'AWS/RDS'
                DimName   = 'DBInstanceIdentifier'
                Metrics   = @(
                    @{ Name = 'CPUUtilization';      Stat = 'Average' }
                    @{ Name = 'FreeableMemory';      Stat = 'Average' }
                    @{ Name = 'DatabaseConnections'; Stat = 'Average' }
                    @{ Name = 'ReadIOPS';            Stat = 'Average' }
                    @{ Name = 'WriteIOPS';           Stat = 'Average' }
                    @{ Name = 'FreeStorageSpace';    Stat = 'Average' }
                )
            }
            'ELB' = @{
                Namespace = 'AWS/ApplicationELB'
                DimName   = 'LoadBalancer'
                Metrics   = @(
                    @{ Name = 'RequestCount';          Stat = 'Sum' }
                    @{ Name = 'TargetResponseTime';    Stat = 'Average' }
                    @{ Name = 'HealthyHostCount';      Stat = 'Average' }
                    @{ Name = 'UnHealthyHostCount';    Stat = 'Average' }
                    @{ Name = 'ActiveConnectionCount'; Stat = 'Sum' }
                    @{ Name = 'HTTPCode_ELB_5XX_Count';Stat = 'Sum' }
                )
            }
        }

        $baseAttrs = @{
            'DiscoveryHelper.AWS' = 'true'
            'DiscoveryHelper.AWS.LastRun' = (Get-Date).ToUniversalTime().ToString('o')
        }

        foreach ($resKey in @($resourceMap.Keys | Sort-Object)) {
            $res = $resourceMap[$resKey]
            $resName = $res.Name

            $resAttrs = $baseAttrs.Clone()
            $resAttrs['AWS.DeviceType']    = $res.Type
            $resAttrs['AWS.ResourceName']  = $resName
            $resAttrs['AWS.InstanceId']    = $res.InstId
            $resAttrs['AWS.Region']        = $res.Region
            $resAttrs['AWS.AZ']            = $res.AZ
            $resAttrs['AWS.InstanceType']  = $res.InstType
            $resAttrs['AWS.State']         = $res.State
            $resAttrs['AWS.VpcId']         = $res.VpcId
            if ($res.IP) { $resAttrs['AWS.IPAddress'] = $res.IP }
            if ($res.PrivateIP) { $resAttrs['AWS.PrivateIP'] = $res.PrivateIP }
            if ($res.Platform) { $resAttrs['AWS.Platform'] = $res.Platform }

            # --- Active Monitor: Ping (if IP available) ---
            if ($res.IP) {
                $items += New-DiscoveredItem `
                    -Name "AWS - Ping $resName" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'Ping' `
                    -MonitorParams @{
                        Description = "Ping monitor for AWS $($res.Type) $resName ($($res.IP))"
                    } `
                    -UniqueKey "AWS:$($res.Region):$($res.Type):${resName}:active:ping" `
                    -Attributes $resAttrs `
                    -Tags @('aws', $res.Type, $resName, $res.Region)
            }

            # --- Performance Monitors: CloudWatch (per metric) ---
            $cwDef = $cwMetrics[$res.Type]
            if ($cwDef) {
                # Determine dimension value
                $dimValue = $res.InstId
                if ($res.Type -eq 'ELB' -and $res.ARN) {
                    # CloudWatch expects the ARN suffix after :loadbalancer/
                    $arnParts = $res.ARN -split ':loadbalancer/'
                    if ($arnParts.Count -ge 2) {
                        $dimValue = $arnParts[1]
                    }
                }

                foreach ($metric in $cwDef.Metrics) {
                    $items += New-DiscoveredItem `
                        -Name "AWS - $resName - $($metric.Name)" `
                        -ItemType 'PerformanceMonitor' `
                        -MonitorType 'CloudWatch' `
                        -MonitorParams @{
                            CloudWatchNamespace  = $cwDef.Namespace
                            CloudWatchMetric     = $metric.Name
                            CloudWatchRegion     = $res.Region
                            CloudWatchStatistic  = $metric.Stat
                            CloudWatchDimensions = "$($cwDef.DimName)=$dimValue"
                        } `
                        -UniqueKey "AWS:$($res.Region):$($res.Type):${resName}:perf:$($metric.Name)" `
                        -Attributes $resAttrs `
                        -Tags @('aws', $res.Type, $resName, $res.Region, $metric.Name)
                }
            }
        }

        $accessKey = $null
        $secretKey = $null
        return $items
    }

# ==============================================================================
# Export-AWSDiscoveryDashboardHtml
# ==============================================================================
function Export-AWSDiscoveryDashboardHtml {
    <#
    .SYNOPSIS
        Generates an AWS dashboard HTML file from resource data.
    .DESCRIPTION
        Reads the AWS dashboard template, injects column definitions
        and row data as JSON, and writes the final HTML to OutputPath.
    .PARAMETER DashboardData
        Array of PSCustomObject rows from Get-AWSDashboard.
    .PARAMETER OutputPath
        File path for the generated HTML.
    .PARAMETER ReportTitle
        Dashboard title shown in header and browser tab.
    .PARAMETER TemplatePath
        Path to AWS-Dashboard-Template.html.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$DashboardData,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$ReportTitle = 'AWS Dashboard',
        [string]$TemplatePath
    )

    if (-not $TemplatePath) {
        $TemplatePath = Join-Path $PSScriptRoot 'AWS-Dashboard-Template.html'
        if (-not (Test-Path $TemplatePath)) {
            $TemplatePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'aws\AWS-Dashboard-Template.html'
        }
    }
    if (-not (Test-Path $TemplatePath)) {
        Write-Error "Template not found: $TemplatePath"
        return
    }

    $firstObj = $DashboardData | Select-Object -First 1
    $columns = @()
    if ($firstObj) {
        foreach ($prop in $firstObj.PSObject.Properties) {
            $col = @{
                field      = $prop.Name
                title      = ($prop.Name -creplace '(?<=[a-z])([A-Z])', ' $1').Trim()
                sortable   = $true
                searchable = $true
            }
            if ($prop.Name -eq 'State') { $col.formatter = 'formatState' }
            $columns += $col
        }
    } else {
        # Empty dataset - provide default AWS resource columns
        $defaultFields = @('ResourceType','Name','State','IPAddress','PrivateIP','Region','AvailabilityZone','InstanceType','Platform','VpcId','InstanceId')
        foreach ($f in $defaultFields) {
            $col = @{
                field      = $f
                title      = ($f -creplace '(?<=[a-z])([A-Z])', ' $1').Trim()
                sortable   = $true
                searchable = $true
            }
            if ($f -eq 'State') { $col.formatter = 'formatState' }
            $columns += $col
        }
    }

    $columnsJson = $columns | ConvertTo-Json -Depth 5 -Compress
    if ($DashboardData -and $DashboardData.Count -gt 0) {
        $dataJson = ConvertTo-Json -InputObject @($DashboardData) -Depth 5 -Compress
    } else {
        $dataJson = '[]'
    }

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
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCB47GWNabxmvH7t
# 0wXf8GQLOKxIXPPTyNPFbCzBEi5VH6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAj
# O25dcHxkpvR25EfMW8JRvaiOUxLZx7HjnM9n/2NepjANBgkqhkiG9w0BAQEFAASC
# AgDg5+aoXnEm4KyHVqKufbElt7oidNMhsMw63p9N5bGwbLxxPkaErqBk+EM6Jnzy
# +Wy7lbfRWH876cyXmVMji9miI6HI3TwoAzSi5t1MBSfwzmMbrvSq1LZwDr6MViDd
# RECVXbQ/6mZI9YHdRgvzWU337saz+TvGdjK0RfcQHsR0piB7Gvk1GpuTMtU6k5zm
# qY+pyoWNS0U3zoXegz0JugVzwiUznw7tSl1HVQYauKKnJOvf62FmpsfpGlH1osyJ
# eXOFUJAXZdedkFZ68MAOZo96vSckuxB9wmfhbBCkSP48jQCA3QaD4tW8efEbZir/
# uTnT6jrbltYUCH+ZTJ1B+bR8mWP8oI3SECeNQLV30ybWyoeHboxyGtJofQ1klUep
# nf0d2vfyx4ME/HnSiOtq4YCDUU18Z2thTQpBcWtus1Cmxe0QlMu9G3pcI5Bzyh0Y
# CibaJVAVvs2emCJzj4QJG/79aw9bCumK4Ru28Fh/69IWacpvqnBu2OntEjvE7ho5
# zQ0npiwCK94rtmdMS2KZf4x3qttr9+tR5dRef2StUXLdDpShHOlaEpI49RkO8kmC
# H2WBC6sgSeYFb+F+i5oHDtG4kOpGDvtj8KfmHvvXOqwm3FFBwAb138mXybZuk3zC
# MARgMgjLyiLB+1X0OUQzoWc+zxvgPxoIkY1BcmMi4S47jqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjExMjkwMTExMDBaMC8GCSqGSIb3DQEJBDEiBCC7QJLvFE5S
# w597iHtzEC1Bi5mk++qri0MgkjQ51bmLHzANBgkqhkiG9w0BAQEFAASCAgB7fyqx
# 4SdfFJG3iDjkUUtVGe+5seLbisSknu9LIXeiQ0Lg7o6aHP+PZmqIaPu0cFAgHrGL
# 4vUsAJBvCh4lRZP1fzd0jyegGwxNH37wTjMK2yhMaSVzeD5KTu2lYlbAtbdPYCI8
# FDxgbh9CtXRSJi/3bZ7BkvprgXvcsjmia4UUiJHR7lNDKjMcTD9hr81D2K1dLCGV
# tXn+mSjbKKUS9HdRJ5QtuAv5TqXQ7j0ti4nWxzx2MAX/u3wMwlQtwHXHtOKpWqXh
# 4U6pIenclrddDADvg53AsfQKBb0UEeweY1f16eyNyrmY8rGJdr4gXrzS/cPcyAI+
# SgzEpXHMSf7YjVni4B2tWCXpJmi30j/W+vtyDyO11AsPDl8hGJ0guJ3p8RZ4VVOI
# 3Rp6UUOp5yQVxRCDHKOnCbBz57Kb15GBCCR9cBJLaugGxAcTj6Qg3/2Ws61Qi9jM
# q5dLwCywzHkQ7NREKpN8dsluNbiBrsXV4ekkc3cy4QCuKV/u9S8zsGD4jPrqT8AR
# WY8LN4glaQrqrPg/NPkvadsCV/lOGuFYaI1HOYy4akXBSFAO4jv+pJsI5t0jyZsY
# YWcGLZDCe3zygqSPRvh4yf++B0VGyQoG43paxH3yl1ZD5psqiDKwB3TrVT7HKE/q
# ehJRkR5jWLBOBPIWBZuiTfdXl8H035ktDEcJUg==
# SIG # End signature block
