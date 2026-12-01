# =============================================================================
# AWS Helpers for WhatsUpGoldPS
#
# Two collection methods supported:
#   [1] AWS.Tools PowerShell modules (AWS.Tools.EC2, CloudWatch, RDS, etc.)
#   [2] Direct REST API calls (zero external dependencies -- uses SigV4 signing)
#
# Functions suffixed with "REST" use the AWS REST/Query API directly.
# Functions without the suffix use the AWS.Tools cmdlets.
# =============================================================================

function Connect-AWSProfile {
    <#
    .SYNOPSIS
        Configures AWS credentials for the current session.
    .DESCRIPTION
        Sets up AWS credentials using an Access Key and Secret Key pair.
        Optionally sets the default region. Validates connectivity by
        calling Get-EC2Region.
    .PARAMETER AccessKey
        The AWS IAM access key ID.
    .PARAMETER SecretKey
        The AWS IAM secret access key.
    .PARAMETER Region
        The default AWS region (e.g. us-east-1). Defaults to us-east-1.
    .PARAMETER ProfileName
        Use a stored AWS credential profile instead of keys.
    .EXAMPLE
        Connect-AWSProfile -AccessKey "AKIAIOSFODNN7EXAMPLE" -SecretKey "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" -Region "us-east-1"
        Authenticates to AWS using an IAM access key pair in the us-east-1 region.
    .EXAMPLE
        Connect-AWSProfile -ProfileName "MyStoredProfile" -Region "eu-west-1"
        Authenticates using a previously stored credential profile and sets the default region to eu-west-1.
    #>
    param(
        [Parameter(ParameterSetName = "Keys", Mandatory)][string]$AccessKey,
        [Parameter(ParameterSetName = "Keys", Mandatory)][string]$SecretKey,
        [Parameter(ParameterSetName = "Profile", Mandatory)][string]$ProfileName,
        [string]$Region = "us-east-1"
    )

    if ($PSCmdlet.ParameterSetName -eq "Keys") {
        Set-AWSCredential -AccessKey $AccessKey -SecretKey $SecretKey -StoreAs "WhatsUpGoldPS_Session"
        Initialize-AWSDefaultConfiguration -ProfileName "WhatsUpGoldPS_Session" -Region $Region
    }
    else {
        Initialize-AWSDefaultConfiguration -ProfileName $ProfileName -Region $Region
    }

    # Validate connectivity
    try {
        Get-EC2Region -Region $Region -ErrorAction Stop | Out-Null
        Write-Verbose "Connected to AWS region $Region"
    }
    catch {
        throw "Failed to connect to AWS: $($_.Exception.Message)"
    }
}

function Get-AWSRegionList {
    <#
    .SYNOPSIS
        Returns all enabled AWS regions.
    .DESCRIPTION
        Wraps Get-EC2Region and returns a simplified collection.
    .EXAMPLE
        Get-AWSRegionList
        Returns all enabled AWS regions with their endpoint URLs.
    .EXAMPLE
        Get-AWSRegionList | Where-Object { $_.RegionName -like "us-*" }
        Returns only US-based AWS regions.
    #>

    $regions = Get-EC2Region -ErrorAction Stop
    foreach ($r in $regions) {
        [PSCustomObject]@{
            RegionName = "$($r.RegionName)"
            Endpoint   = "$($r.Endpoint)"
        }
    }
}

function Get-AWSEC2Instances {
    <#
    .SYNOPSIS
        Returns all EC2 instances in the specified region.
    .DESCRIPTION
        Wraps Get-EC2Instance and returns a detailed collection of instance
        objects with key properties suitable for WUG device creation.
    .PARAMETER Region
        The AWS region to query. If omitted, uses the default region.
    .EXAMPLE
        Get-AWSEC2Instances
        Returns all EC2 instances in the default region.
    .EXAMPLE
        Get-AWSEC2Instances -Region "us-west-2"
        Returns all EC2 instances in the us-west-2 region.
    .EXAMPLE
        Get-AWSEC2Instances -Region "eu-west-1" | Where-Object { $_.State -eq "running" }
        Returns only running EC2 instances in the eu-west-1 region.
    #>
    param(
        [string]$Region
    )

    $splat = @{ ErrorAction = "Stop" }
    if ($Region) { $splat["Region"] = $Region }

    $reservations = Get-EC2Instance @splat
    foreach ($reservation in $reservations) {
        foreach ($inst in $reservation.Instances) {
            # Name tag
            $nameTag = ($inst.Tags | Where-Object { $_.Key -eq "Name" }).Value
            if (-not $nameTag) { $nameTag = $inst.InstanceId }

            # All tags as string
            $tagsStr = if ($inst.Tags) {
                ($inst.Tags | ForEach-Object { "$($_.Key)=$($_.Value)" }) -join "; "
            } else { "" }

            # Security groups
            $sgNames = ($inst.SecurityGroups | ForEach-Object { $_.GroupName }) -join ", "
            $sgIds   = ($inst.SecurityGroups | ForEach-Object { $_.GroupId }) -join ", "

            # Block devices
            $diskCount = @($inst.BlockDeviceMappings).Count
            $rootDevice = "$($inst.RootDeviceType)"

            # Network
            $publicIP  = if ($inst.PublicIpAddress) { "$($inst.PublicIpAddress)" } else { "N/A" }
            $privateIP = if ($inst.PrivateIpAddress) { "$($inst.PrivateIpAddress)" } else { "N/A" }

            [PSCustomObject]@{
                InstanceId       = "$($inst.InstanceId)"
                Name             = $nameTag
                InstanceType     = "$($inst.InstanceType)"
                State            = "$($inst.State.Name)"
                Region           = if ($Region) { $Region } else { (Get-DefaultAWSRegion).Region }
                AvailabilityZone = "$($inst.Placement.AvailabilityZone)"
                VpcId            = "$($inst.VpcId)"
                SubnetId         = "$($inst.SubnetId)"
                PublicIP         = $publicIP
                PrivateIP        = $privateIP
                PublicDnsName    = if ($inst.PublicDnsName) { "$($inst.PublicDnsName)" } else { "N/A" }
                PrivateDnsName   = if ($inst.PrivateDnsName) { "$($inst.PrivateDnsName)" } else { "N/A" }
                Platform         = if ($inst.PlatformDetails) { "$($inst.PlatformDetails)" } else { "Linux/UNIX" }
                Architecture     = "$($inst.Architecture)"
                ImageId          = "$($inst.ImageId)"
                KeyName          = if ($inst.KeyName) { "$($inst.KeyName)" } else { "N/A" }
                LaunchTime       = "$($inst.LaunchTime.ToString('yyyy-MM-dd HH:mm:ss'))"
                SecurityGroups   = $sgNames
                SecurityGroupIds = $sgIds
                DiskCount        = "$diskCount"
                RootDeviceType   = $rootDevice
                Tags             = $tagsStr
                IAMRole          = if ($inst.IamInstanceProfile) { "$($inst.IamInstanceProfile.Arn)" } else { "N/A" }
                Monitoring       = "$($inst.Monitoring.State)"
            }
        }
    }
}

function Get-AWSRDSInstances {
    <#
    .SYNOPSIS
        Returns all RDS database instances in the specified region.
    .PARAMETER Region
        The AWS region to query.
    .EXAMPLE
        Get-AWSRDSInstances
        Returns all RDS database instances in the default region.
    .EXAMPLE
        Get-AWSRDSInstances -Region "us-east-1"
        Returns all RDS instances in us-east-1 with endpoint, engine, and status details.
    .EXAMPLE
        Get-AWSRDSInstances | Where-Object { $_.Engine -eq "mysql" }
        Returns only MySQL RDS instances.
    #>
    param(
        [string]$Region
    )

    $splat = @{ ErrorAction = "Stop" }
    if ($Region) { $splat["Region"] = $Region }

    $instances = Get-RDSDBInstance @splat
    foreach ($db in $instances) {
        $endpoint = if ($db.Endpoint) { "$($db.Endpoint.Address)" } else { "N/A" }
        $port     = if ($db.Endpoint) { "$($db.Endpoint.Port)" } else { "N/A" }

        [PSCustomObject]@{
            DBInstanceId      = "$($db.DBInstanceIdentifier)"
            Engine            = "$($db.Engine)"
            EngineVersion     = "$($db.EngineVersion)"
            DBInstanceClass   = "$($db.DBInstanceClass)"
            Status            = "$($db.DBInstanceStatus)"
            Endpoint          = $endpoint
            Port              = $port
            Region            = if ($Region) { $Region } else { (Get-DefaultAWSRegion).Region }
            AvailabilityZone  = "$($db.AvailabilityZone)"
            MultiAZ           = "$($db.MultiAZ)"
            StorageType       = "$($db.StorageType)"
            AllocatedStorageGB = "$($db.AllocatedStorage)"
            VpcId             = if ($db.DBSubnetGroup) { "$($db.DBSubnetGroup.VpcId)" } else { "N/A" }
            PubliclyAccessible = "$($db.PubliclyAccessible)"
            StorageEncrypted  = "$($db.StorageEncrypted)"
            DBName            = if ($db.DBName) { "$($db.DBName)" } else { "N/A" }
            MasterUsername    = "$($db.MasterUsername)"
            BackupRetention   = "$($db.BackupRetentionPeriod)"
            ARN               = "$($db.DBInstanceArn)"
        }
    }
}

function Get-AWSLoadBalancers {
    <#
    .SYNOPSIS
        Returns all ELBv2 (ALB/NLB) load balancers in the specified region.
    .PARAMETER Region
        The AWS region to query.
    .EXAMPLE
        Get-AWSLoadBalancers
        Returns all ALB and NLB load balancers in the default region.
    .EXAMPLE
        Get-AWSLoadBalancers -Region "us-west-2"
        Returns all load balancers in us-west-2 with DNS names, type, and state.
    .EXAMPLE
        Get-AWSLoadBalancers | Where-Object { $_.Type -eq "application" }
        Returns only Application Load Balancers.
    #>
    param(
        [string]$Region
    )

    $splat = @{ ErrorAction = "Stop" }
    if ($Region) { $splat["Region"] = $Region }

    $lbs = Get-ELB2LoadBalancer @splat
    foreach ($lb in $lbs) {
        $dnsName = if ($lb.DNSName) { "$($lb.DNSName)" } else { "N/A" }
        $azs = ($lb.AvailabilityZones | ForEach-Object { $_.ZoneName }) -join ", "

        [PSCustomObject]@{
            LoadBalancerName = "$($lb.LoadBalancerName)"
            Type             = "$($lb.Type)"
            Scheme           = "$($lb.Scheme)"
            State            = "$($lb.State.Code)"
            DNSName          = $dnsName
            Region           = if ($Region) { $Region } else { (Get-DefaultAWSRegion).Region }
            VpcId            = "$($lb.VpcId)"
            AvailabilityZones = $azs
            ARN              = "$($lb.LoadBalancerArn)"
        }
    }
}

function Get-AWSCloudWatchMetrics {
    <#
    .SYNOPSIS
        Returns recent CloudWatch metric data for an AWS resource.
    .DESCRIPTION
        Queries CloudWatch for the specified namespace/dimensions and returns
        the latest data points for common metrics.
    .PARAMETER Namespace
        The CloudWatch namespace (e.g. AWS/EC2, AWS/RDS).
    .PARAMETER DimensionName
        The dimension name (e.g. InstanceId, DBInstanceIdentifier).
    .PARAMETER DimensionValue
        The dimension value (the resource ID).
    .PARAMETER MetricNames
        Array of metric names to retrieve. If omitted, uses defaults per namespace.
    .PARAMETER Region
        The AWS region.
    .EXAMPLE
        Get-AWSCloudWatchMetrics -Namespace "AWS/EC2" -DimensionName "InstanceId" -DimensionValue "i-0123456789abcdef0"
        Returns default EC2 metrics (CPUUtilization, NetworkIn, etc.) for the specified instance.
    .EXAMPLE
        Get-AWSCloudWatchMetrics -Namespace "AWS/RDS" -DimensionName "DBInstanceIdentifier" -DimensionValue "mydb" -Region "us-east-1"
        Returns default RDS metrics for the specified database in us-east-1.
    .EXAMPLE
        Get-AWSCloudWatchMetrics -Namespace "AWS/EC2" -DimensionName "InstanceId" -DimensionValue "i-0123456789abcdef0" -MetricNames @("CPUUtilization")
        Returns only the CPUUtilization metric for the specified EC2 instance.
    #>
    param(
        [Parameter(Mandatory)][string]$Namespace,
        [Parameter(Mandatory)][string]$DimensionName,
        [Parameter(Mandatory)][string]$DimensionValue,
        [string[]]$MetricNames,
        [string]$Region
    )

    # Default metrics per namespace
    if (-not $MetricNames) {
        $MetricNames = switch ($Namespace) {
            "AWS/EC2" { @("CPUUtilization", "NetworkIn", "NetworkOut", "DiskReadOps", "DiskWriteOps",
                          "StatusCheckFailed", "StatusCheckFailed_Instance", "StatusCheckFailed_System") }
            "AWS/RDS" { @("CPUUtilization", "FreeableMemory", "ReadIOPS", "WriteIOPS",
                          "DatabaseConnections", "FreeStorageSpace") }
            "AWS/ELB" { @("RequestCount", "HealthyHostCount", "UnHealthyHostCount", "Latency") }
            "AWS/ApplicationELB" { @("RequestCount", "TargetResponseTime", "HealthyHostCount",
                                     "UnHealthyHostCount", "HTTPCode_ELB_5XX_Count") }
            "AWS/NetworkELB" { @("ActiveFlowCount", "NewFlowCount", "ProcessedBytes",
                                 "HealthyHostCount", "UnHealthyHostCount") }
            default { @() }
        }
    }

    $dimension = [Amazon.CloudWatch.Model.Dimension]::new()
    $dimension.Name  = $DimensionName
    $dimension.Value = $DimensionValue

    $splat = @{ ErrorAction = "Stop" }
    if ($Region) { $splat["Region"] = $Region }

    $results = @()
    foreach ($metricName in $MetricNames) {
        try {
            $data = Get-CWMetricStatistic `
                -Namespace $Namespace `
                -MetricName $metricName `
                -Dimension $dimension `
                -StartTime (Get-Date).AddHours(-1) `
                -EndTime (Get-Date) `
                -Period 300 `
                -Statistic "Average" `
                @splat

            $lastValue = "N/A"
            if ($data.Datapoints) {
                $latest = $data.Datapoints | Sort-Object Timestamp | Select-Object -Last 1
                if ($null -ne $latest.Average) {
                    $lastValue = "$([math]::Round($latest.Average, 4))"
                }
            }

            $results += [PSCustomObject]@{
                MetricName = $metricName
                Namespace  = $Namespace
                LastValue  = $lastValue
                Unit       = if ($data.Datapoints) { "$($data.Datapoints[0].Unit)" } else { "N/A" }
            }
        }
        catch {
            Write-Verbose "Could not retrieve $metricName from $Namespace : $($_.Exception.Message)"
        }
    }

    return $results
}

function Resolve-AWSResourceIP {
    <#
    .SYNOPSIS
        Resolves an IP address for an AWS resource.
    .DESCRIPTION
        For EC2 instances returns the public IP (preferred) or private IP.
        For RDS instances resolves the endpoint FQDN via DNS.
        For load balancers resolves the DNS name.
    .PARAMETER ResourceType
        The type of resource: EC2, RDS, or ELB.
    .PARAMETER Resource
        The resource object from the corresponding Get-AWS* function.
    .EXAMPLE
        $instances = Get-AWSEC2Instances
        $ip = Resolve-AWSResourceIP -ResourceType "EC2" -Resource $instances[0]
        Resolves the IP address for the first EC2 instance (prefers public IP).
    .EXAMPLE
        $rds = Get-AWSRDSInstances
        Resolve-AWSResourceIP -ResourceType "RDS" -Resource $rds[0]
        Resolves the IP address for an RDS instance by performing DNS lookup on its endpoint.
    .EXAMPLE
        $elbs = Get-AWSLoadBalancers
        Resolve-AWSResourceIP -ResourceType "ELB" -Resource $elbs[0]
        Resolves the IP address for a load balancer by performing DNS lookup on its DNS name.
    #>
    param(
        [Parameter(Mandatory)][ValidateSet("EC2", "RDS", "ELB")][string]$ResourceType,
        [Parameter(Mandatory)]$Resource
    )

    $ip = $null

    switch ($ResourceType) {
        "EC2" {
            if ($Resource.PublicIP -and $Resource.PublicIP -ne "N/A") {
                $ip = $Resource.PublicIP
            }
            elseif ($Resource.PrivateIP -and $Resource.PrivateIP -ne "N/A") {
                $ip = $Resource.PrivateIP
            }
        }
        "RDS" {
            if ($Resource.Endpoint -and $Resource.Endpoint -ne "N/A") {
                try {
                    $resolved = [System.Net.Dns]::GetHostAddresses($Resource.Endpoint) | Select-Object -First 1
                    if ($resolved) { $ip = $resolved.IPAddressToString }
                }
                catch {
                    Write-Verbose "Could not resolve RDS endpoint $($Resource.Endpoint): $($_.Exception.Message)"
                }
            }
        }
        "ELB" {
            if ($Resource.DNSName -and $Resource.DNSName -ne "N/A") {
                try {
                    $resolved = [System.Net.Dns]::GetHostAddresses($Resource.DNSName) | Select-Object -First 1
                    if ($resolved) { $ip = $resolved.IPAddressToString }
                }
                catch {
                    Write-Verbose "Could not resolve ELB DNS $($Resource.DNSName): $($_.Exception.Message)"
                }
            }
        }
    }

    return $ip
}

function Get-AWSDashboard {
    <#
    .SYNOPSIS
        Builds a unified dashboard view of AWS EC2, RDS, and ELB resources.
    .DESCRIPTION
        Queries each specified region for EC2 instances, RDS databases, and ELBv2
        load balancers then returns a flat collection suitable for Bootstrap Table
        display. Each row represents a resource with resolved IP addresses,
        instance type, platform, VPC, and monitoring status.
    .PARAMETER Regions
        Array of AWS region names to query (e.g. "us-east-1","eu-west-1").
        Defaults to the current default region if omitted.
    .PARAMETER IncludeRDS
        Include RDS instances in the results. Defaults to $true.
    .PARAMETER IncludeELB
        Include ELBv2 load balancers in the results. Defaults to $true.
    .EXAMPLE
        Get-AWSDashboard

        Returns all EC2, RDS, and ELB resources in the current default region.
    .EXAMPLE
        Get-AWSDashboard -Regions "us-east-1","us-west-2" -IncludeRDS $false

        Returns EC2 and ELB resources across two regions.
    .EXAMPLE
        Connect-AWSProfile -ProfileName "prod"
        $data = Get-AWSDashboard -Regions "us-east-1","eu-west-1"
        Export-AWSDashboardHtml -DashboardData $data -OutputPath "C:\Reports\aws.html"
        Start-Process "C:\Reports\aws.html"

        End-to-end: authenticate, gather data across regions, export HTML, and open in browser.
    .OUTPUTS
        PSCustomObject[]
        Each object contains resource details: ResourceType, Name, State, IPAddress,
        PrivateIP, Region, AvailabilityZone, InstanceType, Platform, VpcId, DiskCount,
        LaunchTime, Monitoring, Tags.
    .NOTES
        Author  : jason@wug.ninja
        Version : 1.0.0
        Date    : 2025-07-15
        Requires: PowerShell 5.1+, AWS.Tools PowerShell modules (AWS.Tools.EC2, AWS.Tools.RDS, AWS.Tools.ElasticLoadBalancingV2).
    .LINK
        https://github.com/jayyx2/WhatsUpGoldPS
    #>
    param(
        [string[]]$Regions,
        [bool]$IncludeRDS = $true,
        [bool]$IncludeELB = $true
    )

    if (-not $Regions) { $Regions = @((Get-DefaultAWSRegion).Region) }

    $results = @()
    foreach ($region in $Regions) {
        # EC2
        try {
            $instances = Get-AWSEC2Instances -Region $region
            foreach ($inst in $instances) {
                $ip = Resolve-AWSResourceIP -ResourceType "EC2" -Resource $inst
                $results += [PSCustomObject]@{
                    ResourceType     = "EC2"
                    Name             = $inst.Name
                    State            = $inst.State
                    IPAddress        = if ($ip) { $ip } else { "N/A" }
                    PrivateIP        = $inst.PrivateIP
                    Region           = $inst.Region
                    AvailabilityZone = $inst.AvailabilityZone
                    InstanceType     = $inst.InstanceType
                    Platform         = $inst.Platform
                    VpcId            = $inst.VpcId
                    DiskCount        = $inst.DiskCount
                    LaunchTime       = $inst.LaunchTime
                    Monitoring       = $inst.Monitoring
                    Tags             = $inst.Tags
                }
            }
        }
        catch { Write-Warning "EC2 query failed for ${region}: $($_.Exception.Message)" }

        # RDS
        if ($IncludeRDS) {
            try {
                $rdsInstances = Get-AWSRDSInstances -Region $region
                foreach ($db in $rdsInstances) {
                    $ip = Resolve-AWSResourceIP -ResourceType "RDS" -Resource $db
                    $results += [PSCustomObject]@{
                        ResourceType     = "RDS"
                        Name             = $db.DBInstanceId
                        State            = $db.Status
                        IPAddress        = if ($ip) { $ip } else { "N/A" }
                        PrivateIP        = "N/A"
                        Region           = $db.Region
                        AvailabilityZone = $db.AvailabilityZone
                        InstanceType     = $db.DBInstanceClass
                        Platform         = "$($db.Engine) $($db.EngineVersion)"
                        VpcId            = $db.VpcId
                        DiskCount        = $db.AllocatedStorageGB
                        LaunchTime       = "N/A"
                        Monitoring       = "N/A"
                        Tags             = ""
                    }
                }
            }
            catch { Write-Warning "RDS query failed for ${region}: $($_.Exception.Message)" }
        }

        # ELB
        if ($IncludeELB) {
            try {
                $lbs = Get-AWSLoadBalancers -Region $region
                foreach ($lb in $lbs) {
                    $ip = Resolve-AWSResourceIP -ResourceType "ELB" -Resource $lb
                    $results += [PSCustomObject]@{
                        ResourceType     = "ELB"
                        Name             = $lb.LoadBalancerName
                        State            = $lb.State
                        IPAddress        = if ($ip) { $ip } else { "N/A" }
                        PrivateIP        = "N/A"
                        Region           = $lb.Region
                        AvailabilityZone = $lb.AvailabilityZones
                        InstanceType     = "$($lb.Type)/$($lb.Scheme)"
                        Platform         = "ELBv2"
                        VpcId            = $lb.VpcId
                        DiskCount        = "N/A"
                        LaunchTime       = "N/A"
                        Monitoring       = "N/A"
                        Tags             = ""
                    }
                }
            }
            catch { Write-Warning "ELB query failed for ${region}: $($_.Exception.Message)" }
        }
    }

    return $results
}

function Export-AWSDashboardHtml {
    <#
    .SYNOPSIS
        Renders AWS dashboard data into a self-contained HTML file.
    .DESCRIPTION
        Takes the output of Get-AWSDashboard and generates a Bootstrap-based
        HTML report with sortable, searchable, and exportable tables. The report
        uses Bootstrap 5 and Bootstrap-Table for interactive filtering, sorting,
        column toggling, and CSV/JSON export.
    .PARAMETER DashboardData
        Array of PSCustomObject from Get-AWSDashboard containing EC2, RDS, and ELB details.
    .PARAMETER OutputPath
        File path for the output HTML file. Parent directory must exist.
    .PARAMETER ReportTitle
        Title shown in the report header. Defaults to "AWS Dashboard".
    .PARAMETER TemplatePath
        Optional path to a custom HTML template. If omitted, uses the
        AWS-Dashboard-Template.html in the same directory as this script.
    .EXAMPLE
        $data = Get-AWSDashboard -Regions "us-east-1"
        Export-AWSDashboardHtml -DashboardData $data -OutputPath "C:\Reports\aws.html"

        Exports the dashboard data to an HTML file using the default template.
    .EXAMPLE
        Export-AWSDashboardHtml -DashboardData $data -OutputPath "$env:TEMP\aws.html" -ReportTitle "Production AWS"

        Exports with a custom report title.
    .EXAMPLE
        Connect-AWSProfile -ProfileName "prod"
        $data = Get-AWSDashboard -Regions "us-east-1"
        Export-AWSDashboardHtml -DashboardData $data -OutputPath "C:\Reports\aws.html"
        Start-Process "C:\Reports\aws.html"

        Full pipeline: authenticate, gather, export, and open the report in a browser.
    .OUTPUTS
        System.Void
        Writes an HTML file to the path specified by OutputPath.
    .NOTES
        Author  : jason@wug.ninja
        Version : 1.0.0
        Date    : 2025-07-15
        Requires: PowerShell 5.1+, AWS-Dashboard-Template.html in the script directory.
    .LINK
        https://github.com/jayyx2/WhatsUpGoldPS
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$DashboardData,
        [Parameter(Mandatory)][string]$OutputPath,
        [string]$ReportTitle = "AWS Dashboard",
        [string]$TemplatePath
    )

    if (-not $TemplatePath) {
        $TemplatePath = Join-Path $PSScriptRoot "AWS-Dashboard-Template.html"
    }

    if (-not (Test-Path $TemplatePath)) {
        throw "HTML template not found at $TemplatePath"
    }

    $firstObj = $DashboardData | Select-Object -First 1
    $columns = @()
    foreach ($prop in $firstObj.PSObject.Properties) {
        $col = @{
            field      = $prop.Name
            title      = ($prop.Name -creplace '([A-Z])', ' $1').Trim()
            sortable   = $true
            searchable = $true
        }
        if ($prop.Name -eq 'State') {
            $col.formatter = 'formatState'
        }
        $columns += $col
    }

    $columnsJson = $columns | ConvertTo-Json -Depth 5 -Compress
    $dataJson    = $DashboardData | ConvertTo-Json -Depth 5 -Compress

    $tableConfig = @"
        columns: $columnsJson,
        data: $dataJson
"@

    $html = Get-Content -Path $TemplatePath -Raw
    $html = $html -replace 'replaceThisHere', $tableConfig
    $html = $html -replace 'ReplaceYourReportNameHere', $ReportTitle
    $html = $html -replace 'ReplaceUpdateTimeHere', (Get-Date).ToString("yyyy-MM-dd HH:mm:ss")

    Set-Content -Path $OutputPath -Value $html -Encoding UTF8
    Write-Verbose "AWS Dashboard HTML written to $OutputPath"
}

# =============================================================================
# REST API Collection Method (zero external dependencies)
# Uses AWS Query/REST API with SigV4 signing via Invoke-RestMethod
# =============================================================================

# Script-scoped credential cache for REST API calls
if (-not (Get-Variable -Name '_AWSRESTAccessKey' -Scope Script -ErrorAction SilentlyContinue)) {
    $script:_AWSRESTAccessKey = $null
    $script:_AWSRESTSecretKey = $null
    $script:_AWSRESTRegion = $null
}

function _AWSHMACSHA256 {
    # Internal helper -- computes HMAC-SHA256
    param([byte[]]$Key, [string]$Message)
    $hmac = New-Object System.Security.Cryptography.HMACSHA256
    $hmac.Key = $Key
    return $hmac.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Message))
}

function _AWSSigV4Sign {
    <#
    .SYNOPSIS
        Internal helper -- generates AWS SigV4 Authorization header components.
    .DESCRIPTION
        Implements the AWS Signature Version 4 signing process for REST API requests.
        Returns a hashtable with the required Authorization header and other headers.
    #>
    param(
        [string]$AccessKey,
        [string]$SecretKey,
        [string]$Region,
        [string]$Service,
        [string]$Method = 'GET',
        [string]$Uri,
        [string]$Body = '',
        [hashtable]$Headers = @{},
        [string]$ContentType = ''
    )

    $now = [DateTime]::UtcNow
    $dateStamp = $now.ToString('yyyyMMdd')
    $amzDate = $now.ToString('yyyyMMddTHHmmssZ')

    $parsedUri = [System.Uri]$Uri
    $canonicalUri = $parsedUri.AbsolutePath
    if (-not $canonicalUri) { $canonicalUri = '/' }
    $canonicalQuery = if ($parsedUri.Query) { $parsedUri.Query.TrimStart('?') } else { '' }
    # Sort query parameters
    if ($canonicalQuery) {
        $qparts = $canonicalQuery -split '&' | Sort-Object
        $canonicalQuery = $qparts -join '&'
    }

    $payloadHash = [System.BitConverter]::ToString(
        [System.Security.Cryptography.SHA256]::Create().ComputeHash(
            [System.Text.Encoding]::UTF8.GetBytes($Body)
        )
    ).Replace('-', '').ToLower()

    $allHeaders = @{
        'host'                 = $parsedUri.Host
        'x-amz-date'          = $amzDate
        'x-amz-content-sha256' = $payloadHash
    }
    if ($ContentType) { $allHeaders['content-type'] = $ContentType }
    foreach ($k in $Headers.Keys) { $allHeaders[$k.ToLower()] = $Headers[$k] }

    $sortedHeaderNames = $allHeaders.Keys | Sort-Object
    $canonicalHeaders = ($sortedHeaderNames | ForEach-Object { "$($_):$($allHeaders[$_])" }) -join "`n"
    $canonicalHeaders += "`n"
    $signedHeaders = ($sortedHeaderNames) -join ';'

    $canonicalRequest = @($Method, $canonicalUri, $canonicalQuery, $canonicalHeaders, $signedHeaders, $payloadHash) -join "`n"

    $credentialScope = "$dateStamp/$Region/$Service/aws4_request"
    $stringToSign = @(
        'AWS4-HMAC-SHA256'
        $amzDate
        $credentialScope
        [System.BitConverter]::ToString(
            [System.Security.Cryptography.SHA256]::Create().ComputeHash(
                [System.Text.Encoding]::UTF8.GetBytes($canonicalRequest)
            )
        ).Replace('-', '').ToLower()
    ) -join "`n"

    $kDate    = _AWSHMACSHA256 -Key ([System.Text.Encoding]::UTF8.GetBytes("AWS4$SecretKey")) -Message $dateStamp
    $kRegion  = _AWSHMACSHA256 -Key $kDate -Message $Region
    $kService = _AWSHMACSHA256 -Key $kRegion -Message $Service
    $kSigning = _AWSHMACSHA256 -Key $kService -Message 'aws4_request'

    $signature = [System.BitConverter]::ToString(
        (_AWSHMACSHA256 -Key $kSigning -Message $stringToSign)
    ).Replace('-', '').ToLower()

    $authHeader = "AWS4-HMAC-SHA256 Credential=$AccessKey/$credentialScope, SignedHeaders=$signedHeaders, Signature=$signature"

    return @{
        Authorization          = $authHeader
        'x-amz-date'           = $amzDate
        'x-amz-content-sha256' = $payloadHash
        'host'                 = $parsedUri.Host
    }
}

function Invoke-AWSREST {
    <#
    .SYNOPSIS
        Internal helper -- calls an AWS REST/Query API endpoint with SigV4.
    .PARAMETER Service
        AWS service name (e.g., ec2, rds, elasticloadbalancing, monitoring).
    .PARAMETER Action
        The API action name.
    .PARAMETER Parameters
        Additional query parameters as a hashtable.
    .PARAMETER Region
        AWS region. Uses cached region if not specified.
    .PARAMETER Method
        HTTP method. Defaults to GET.
    .PARAMETER Version
        API version string.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Service,
        [string]$Action,
        [hashtable]$Parameters = @{},
        [string]$Region,
        [string]$Method = 'GET',
        [string]$Version
    )

    if (-not $script:_AWSRESTAccessKey) {
        throw "AWS REST credentials not set. Call Connect-AWSProfileREST first."
    }
    if (-not $Region) { $Region = $script:_AWSRESTRegion }

    $host_ = "$Service.$Region.amazonaws.com"
    $queryParams = @{}
    if ($Action) { $queryParams['Action'] = $Action }
    if ($Version) { $queryParams['Version'] = $Version }
    foreach ($k in $Parameters.Keys) { $queryParams[$k] = $Parameters[$k] }

    $encodedString = ($queryParams.GetEnumerator() | Sort-Object Name | ForEach-Object {
        "$([uri]::EscapeDataString($_.Name))=$([uri]::EscapeDataString($_.Value))"
    }) -join '&'

    # GET: params in query string. POST: params in form body (avoids
    # .NET Framework [System.Uri] query-string normalization that causes
    # SigV4 SignatureDoesNotMatch on certain AWS services like RDS).
    if ($Method -eq 'GET') {
        $uri = "https://${host_}/?${encodedString}"
        $bodyContent = ''
        $ctype = 'application/xml'
    }
    else {
        $uri = "https://${host_}/"
        $bodyContent = $encodedString
        $ctype = 'application/x-www-form-urlencoded; charset=utf-8'
    }

    $sigParams = @{
        AccessKey = $script:_AWSRESTAccessKey
        SecretKey = $script:_AWSRESTSecretKey
        Region    = $Region
        Service   = $Service
        Method    = $Method
        Uri       = $uri
    }
    if ($Method -ne 'GET') {
        $sigParams.Body        = $bodyContent
        $sigParams.ContentType = $ctype
    }
    $sigHeaders = _AWSSigV4Sign @sigParams

    # PS 5.1: Both Invoke-RestMethod and Invoke-WebRequest reject Authorization
    # headers containing commas (AWS SigV4 format). Use HttpWebRequest directly
    # to bypass all header validation.
    $req = [System.Net.HttpWebRequest]::Create($uri)
    $req.Method = $Method
    $req.Headers.Add('Authorization', $sigHeaders.Authorization)
    $req.Headers.Add('x-amz-date', $sigHeaders.'x-amz-date')
    $req.Headers.Add('x-amz-content-sha256', $sigHeaders.'x-amz-content-sha256')
    $req.ContentType = $ctype
    $req.Accept = 'application/xml'

    if ($bodyContent) {
        $bodyBytes = [System.Text.Encoding]::UTF8.GetBytes($bodyContent)
        $req.ContentLength = $bodyBytes.Length
        $reqStream = $req.GetRequestStream()
        $reqStream.Write($bodyBytes, 0, $bodyBytes.Length)
        $reqStream.Close()
    }

    try {
        $webResp = $req.GetResponse()
    }
    catch [System.Net.WebException] {
        $errResp = $_.Exception.Response
        if ($errResp) {
            $errReader = [System.IO.StreamReader]::new($errResp.GetResponseStream())
            $errBody = $errReader.ReadToEnd()
            $errReader.Close()
            $errResp.Close()
            throw "AWS HTTP $([int]$errResp.StatusCode): $errBody"
        }
        throw
    }
    try {
        $reader = [System.IO.StreamReader]::new($webResp.GetResponseStream())
        $body = $reader.ReadToEnd()
        $reader.Close()
    }
    finally {
        $webResp.Close()
    }

    [xml]$resp = $body
    return $resp
}

function Connect-AWSProfileREST {
    <#
    .SYNOPSIS
        Stores AWS credentials for REST API calls and validates connectivity.
    .PARAMETER AccessKey
        AWS IAM Access Key ID.
    .PARAMETER SecretKey
        AWS IAM Secret Access Key.
    .PARAMETER Region
        Default AWS region. Defaults to us-east-1.
    .EXAMPLE
        Connect-AWSProfileREST -AccessKey 'AKIA...' -SecretKey 'wJalr...' -Region 'us-east-1'
    #>
    param(
        [Parameter(Mandatory)][string]$AccessKey,
        [Parameter(Mandatory)][string]$SecretKey,
        [string]$Region = 'us-east-1'
    )

    $script:_AWSRESTAccessKey = $AccessKey
    $script:_AWSRESTSecretKey = $SecretKey
    $script:_AWSRESTRegion = $Region

    # Validate with a lightweight call
    try {
        $resp = Invoke-AWSREST -Service 'ec2' -Action 'DescribeRegions' -Version '2016-11-15' -Region $Region
        Write-Verbose "AWS REST authenticated. Found $(@($resp.DescribeRegionsResponse.regionInfo.item).Count) regions."
    }
    catch {
        $script:_AWSRESTAccessKey = $null
        $script:_AWSRESTSecretKey = $null
        throw "Failed to validate AWS credentials via REST: $($_.Exception.Message)"
    }
}

function Get-AWSRegionListREST {
    <#
    .SYNOPSIS
        Returns all AWS regions via REST API.
    .EXAMPLE
        Get-AWSRegionListREST
    #>

    $resp = Invoke-AWSREST -Service 'ec2' -Action 'DescribeRegions' -Version '2016-11-15'
    foreach ($r in $resp.DescribeRegionsResponse.regionInfo.item) {
        [PSCustomObject]@{
            RegionName = "$($r.regionName)"
            Endpoint   = "$($r.regionEndpoint)"
        }
    }
}

function Get-AWSEC2InstancesREST {
    <#
    .SYNOPSIS
        Returns all EC2 instances in a region via REST API.
    .PARAMETER Region
        AWS region to query.
    .EXAMPLE
        Get-AWSEC2InstancesREST -Region 'us-east-1'
    #>
    param([string]$Region)

    $reservations = New-Object System.Collections.Generic.List[object]
    $seenTokens = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $nextToken = $null
    do {
        $params = @{}
        if ($nextToken) { $params['NextToken'] = $nextToken }
        $resp = Invoke-AWSREST -Service 'ec2' -Action 'DescribeInstances' -Version '2016-11-15' -Region $Region -Parameters $params
        foreach ($reservation in @($resp.DescribeInstancesResponse.reservationSet.item)) {
            if ($reservation) { $reservations.Add($reservation) }
        }

        $nextToken = [string]$resp.DescribeInstancesResponse.nextToken
        if ($nextToken) {
            if (-not $seenTokens.Add($nextToken)) { throw 'AWS EC2 DescribeInstances returned a repeated NextToken.' }
        }
    } while ($nextToken)
    if ($reservations.Count -eq 0) { return @() }

    foreach ($res in $reservations) {
        foreach ($inst in @($res.instancesSet.item)) {
            $nameTag = ''
            $allTags = ''
            if ($inst.tagSet -and $inst.tagSet.item) {
                $tags = @($inst.tagSet.item)
                $nameObj = $tags | Where-Object { $_.key -eq 'Name' } | Select-Object -First 1
                if ($nameObj) { $nameTag = "$($nameObj.value)" }
                $allTags = ($tags | ForEach-Object { "$($_.key)=$($_.value)" }) -join '; '
            }
            $sgNames = ''; $sgIds = ''
            if ($inst.groupSet -and $inst.groupSet.item) {
                $sgs = @($inst.groupSet.item)
                $sgNames = ($sgs | ForEach-Object { $_.groupName }) -join ', '
                $sgIds = ($sgs | ForEach-Object { $_.groupId }) -join ', '
            }
            $diskCount = 0
            if ($inst.blockDeviceMapping -and $inst.blockDeviceMapping.item) {
                $diskCount = @($inst.blockDeviceMapping.item).Count
            }
            [PSCustomObject]@{
                InstanceId       = "$($inst.instanceId)"
                Name             = $nameTag
                InstanceType     = "$($inst.instanceType)"
                State            = "$($inst.instanceState.name)"
                Region           = if ($Region) { $Region } else { $script:_AWSRESTRegion }
                AvailabilityZone = "$($inst.placement.availabilityZone)"
                VpcId            = "$($inst.vpcId)"
                SubnetId         = "$($inst.subnetId)"
                PublicIP         = if ($inst.ipAddress) { "$($inst.ipAddress)" } else { '' }
                PrivateIP        = if ($inst.privateIpAddress) { "$($inst.privateIpAddress)" } else { '' }
                PublicDnsName    = "$($inst.dnsName)"
                PrivateDnsName   = "$($inst.privateDnsName)"
                Platform         = if ($inst.platformDetails) { "$($inst.platformDetails)" } else { if ($inst.platform) { "$($inst.platform)" } else { 'Linux/UNIX' } }
                Architecture     = "$($inst.architecture)"
                ImageId          = "$($inst.imageId)"
                KeyName          = "$($inst.keyName)"
                LaunchTime       = "$($inst.launchTime)"
                SecurityGroups   = $sgNames
                SecurityGroupIds = $sgIds
                DiskCount        = $diskCount
                RootDeviceType   = "$($inst.rootDeviceType)"
                Tags             = $allTags
                IAMRole          = if ($inst.iamInstanceProfile) { "$($inst.iamInstanceProfile.arn)" } else { '' }
                Monitoring       = "$($inst.monitoring.state)"
            }
        }
    }
}

function Get-AWSRDSInstancesREST {
    <#
    .SYNOPSIS
        Returns all RDS instances in a region via REST API.
    .PARAMETER Region
        AWS region to query.
    .EXAMPLE
        Get-AWSRDSInstancesREST -Region 'us-east-1'
    #>
    param([string]$Region)

    $instances = New-Object System.Collections.Generic.List[object]
    $seenMarkers = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $marker = $null
    do {
        $params = @{}
        if ($marker) { $params['Marker'] = $marker }
        $resp = Invoke-AWSREST -Service 'rds' -Action 'DescribeDBInstances' -Version '2014-10-31' -Region $Region -Parameters $params
        foreach ($instance in @($resp.DescribeDBInstancesResponse.DescribeDBInstancesResult.DBInstances.DBInstance)) {
            if ($instance) { $instances.Add($instance) }
        }

        $marker = [string]$resp.DescribeDBInstancesResponse.DescribeDBInstancesResult.Marker
        if ($marker) {
            if (-not $seenMarkers.Add($marker)) { throw 'AWS RDS DescribeDBInstances returned a repeated Marker.' }
        }
    } while ($marker)
    if ($instances.Count -eq 0) { return @() }

    foreach ($db in $instances) {
        [PSCustomObject]@{
            DBInstanceId       = "$($db.DBInstanceIdentifier)"
            Engine             = "$($db.Engine)"
            EngineVersion      = "$($db.EngineVersion)"
            DBInstanceClass    = "$($db.DBInstanceClass)"
            Status             = "$($db.DBInstanceStatus)"
            Endpoint           = if ($db.Endpoint -and $db.Endpoint.Address) { "$($db.Endpoint.Address)" } else { 'N/A' }
            Port               = if ($db.Endpoint -and $db.Endpoint.Port) { "$($db.Endpoint.Port)" } else { '' }
            Region             = if ($Region) { $Region } else { $script:_AWSRESTRegion }
            AvailabilityZone   = "$($db.AvailabilityZone)"
            MultiAZ            = "$($db.MultiAZ)"
            StorageType        = "$($db.StorageType)"
            AllocatedStorageGB = "$($db.AllocatedStorage)"
            VpcId              = if ($db.DBSubnetGroup -and $db.DBSubnetGroup.VpcId) { "$($db.DBSubnetGroup.VpcId)" } else { '' }
            PubliclyAccessible = "$($db.PubliclyAccessible)"
            StorageEncrypted   = "$($db.StorageEncrypted)"
            DBName             = "$($db.DBName)"
            MasterUsername     = "$($db.MasterUsername)"
            BackupRetention    = "$($db.BackupRetentionPeriod)"
            ARN                = "$($db.DBInstanceArn)"
        }
    }
}

function Get-AWSLoadBalancersREST {
    <#
    .SYNOPSIS
        Returns all ELBv2 load balancers in a region via REST API.
    .PARAMETER Region
        AWS region to query.
    .EXAMPLE
        Get-AWSLoadBalancersREST -Region 'us-east-1'
    #>
    param([string]$Region)

    $lbs = New-Object System.Collections.Generic.List[object]
    $seenMarkers = New-Object 'System.Collections.Generic.HashSet[string]' ([System.StringComparer]::Ordinal)
    $marker = $null
    do {
        $params = @{}
        if ($marker) { $params['Marker'] = $marker }
        $resp = Invoke-AWSREST -Service 'elasticloadbalancing' -Action 'DescribeLoadBalancers' -Version '2015-12-01' -Region $Region -Parameters $params
        foreach ($loadBalancer in @($resp.DescribeLoadBalancersResponse.DescribeLoadBalancersResult.LoadBalancers.member)) {
            if ($loadBalancer) { $lbs.Add($loadBalancer) }
        }

        $marker = [string]$resp.DescribeLoadBalancersResponse.DescribeLoadBalancersResult.NextMarker
        if ($marker) {
            if (-not $seenMarkers.Add($marker)) { throw 'AWS ELBv2 DescribeLoadBalancers returned a repeated NextMarker.' }
        }
    } while ($marker)
    if ($lbs.Count -eq 0) { return @() }

    foreach ($lb in $lbs) {
        $azList = ''
        if ($lb.AvailabilityZones -and $lb.AvailabilityZones.member) {
            $azList = (@($lb.AvailabilityZones.member) | ForEach-Object { $_.ZoneName }) -join ', '
        }
        [PSCustomObject]@{
            LoadBalancerName = "$($lb.LoadBalancerName)"
            Type             = "$($lb.Type)"
            Scheme           = "$($lb.Scheme)"
            State            = if ($lb.State) { "$($lb.State.Code)" } else { 'N/A' }
            DNSName          = "$($lb.DNSName)"
            Region           = if ($Region) { $Region } else { $script:_AWSRESTRegion }
            VpcId            = "$($lb.VpcId)"
            AvailabilityZones = $azList
            ARN              = "$($lb.LoadBalancerArn)"
        }
    }
}

function Get-AWSCloudWatchMetricsREST {
    <#
    .SYNOPSIS
        Returns CloudWatch metric statistics via REST API.
    .PARAMETER Namespace
        CloudWatch namespace (e.g., AWS/EC2, AWS/RDS).
    .PARAMETER DimensionName
        Dimension name (e.g., InstanceId, DBInstanceIdentifier).
    .PARAMETER DimensionValue
        Dimension value.
    .PARAMETER MetricNames
        Optional array of metric names to query.
    .PARAMETER Region
        AWS region.
    .EXAMPLE
        Get-AWSCloudWatchMetricsREST -Namespace 'AWS/EC2' -DimensionName 'InstanceId' -DimensionValue 'i-12345' -Region 'us-east-1'
    #>
    param(
        [Parameter(Mandatory)][string]$Namespace,
        [Parameter(Mandatory)][string]$DimensionName,
        [Parameter(Mandatory)][string]$DimensionValue,
        [string[]]$MetricNames,
        [string]$Region
    )

    $defaultMetrics = @{
        'AWS/EC2'             = @('CPUUtilization','NetworkIn','NetworkOut','DiskReadOps','DiskWriteOps','StatusCheckFailed')
        'AWS/RDS'             = @('CPUUtilization','FreeableMemory','ReadIOPS','WriteIOPS','DatabaseConnections','FreeStorageSpace')
        'AWS/ELB'             = @('RequestCount','HealthyHostCount','UnHealthyHostCount','Latency')
        'AWS/ApplicationELB'  = @('RequestCount','TargetResponseTime','HealthyHostCount','UnHealthyHostCount')
        'AWS/NetworkELB'      = @('ActiveFlowCount','NewFlowCount','ProcessedBytes','HealthyHostCount','UnHealthyHostCount')
    }

    if (-not $MetricNames) {
        $MetricNames = if ($defaultMetrics.ContainsKey($Namespace)) { $defaultMetrics[$Namespace] } else { @('CPUUtilization') }
    }

    $metrics = @()
    $endTime = [DateTime]::UtcNow
    $startTime = $endTime.AddHours(-1)

    foreach ($metricName in $MetricNames) {
        try {
            $params = @{
                'Namespace'                          = $Namespace
                'MetricName'                         = $metricName
                'StartTime'                          = $startTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
                'EndTime'                            = $endTime.ToString('yyyy-MM-ddTHH:mm:ssZ')
                'Period'                             = '300'
                'Statistics.member.1'                = 'Average'
                'Dimensions.member.1.Name'           = $DimensionName
                'Dimensions.member.1.Value'          = $DimensionValue
            }

            $resp = Invoke-AWSREST -Service 'monitoring' -Action 'GetMetricStatistics' -Version '2010-08-01' -Region $Region -Parameters $params
            $datapoints = $resp.GetMetricStatisticsResponse.GetMetricStatisticsResult.Datapoints.member
            $lastValue = 'N/A'
            $unit = 'N/A'
            if ($datapoints) {
                $sorted = @($datapoints) | Sort-Object { [datetime]$_.Timestamp }
                $latest = $sorted | Select-Object -Last 1
                if ($latest.Average) {
                    $lastValue = "$([math]::Round([double]$latest.Average, 4))"
                }
                if ($latest.Unit) { $unit = "$($latest.Unit)" }
            }

            $metrics += [PSCustomObject]@{
                MetricName = $metricName
                Namespace  = $Namespace
                LastValue  = $lastValue
                Unit       = $unit
            }
        }
        catch {
            Write-Verbose "Could not retrieve CloudWatch metric $metricName via REST: $($_.Exception.Message)"
        }
    }

    return $metrics
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCD2pfIRvnl8OmPe
# 5fP6L32erabNa8mskvIECxwgHgDSraCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCCe
# 7E8fCZyE/K/9DWW/jmdQaTlBz+AhMnd1SVNbGcdulTANBgkqhkiG9w0BAQEFAASC
# AgDlJCJ4ycJmRqRypX0j6rccRjd+VTGtjxaFqlp0c2f9AzjeeForDbuT8ibfLO57
# R35qqD9zddUKjRD9PXguwXpFWgSRV6iIG+Sh8Fst/8S0w1bna1ZN+mHpfI/oaH5w
# nH/jH3SXwV5TRbuRaLALJrkURdIFH+AOuGs4UlJs3MiV6DapNL/pBg8HrdGD8upx
# wzOx9tPuwwuxIggOGI2PW3f8fHtdXaHtu8FPmJeqCNevWaATUbeLPUKSS75GqgRA
# FbhIRNbYnbIXMZgd2kGOtKzayWQYw9+fFjkkFEiqMxLpYyjv1Z2WleJ8RO3bLf07
# VD275CS2qGhrTIlh8UEvIWnBgtIEfsMYdO1EwQH1SiGpVgxpWWeSPmRwNY/d10pk
# fhd5Jl+hGbVJvQRmQyt38hYxqydNppYrgiailQ7zil7/cO3aRftYI8u1aabi+Vrg
# AJgLDhxu4fGV4MDAS8tnSFo1OYvdBbkskOet3eHClTni09IHv9+jTON6u1AE0fZg
# H9/OaWuAp4tJW9oOGN4suhFoT0BEfrq3KXt7U8K8krLHD8sWWbtzMqfp1wDFVuTA
# B5JpLm3FYY261kGBcaC+u4UdwOdhZnP2jl8dWj0dJseIPatAD3K251lZ6UFNo7BB
# 16hF1hDjR1Um+P2CV/fHx0sPf763mL7S7x8VT0DZtTqXs6GCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjExMjkwMTEwNTdaMC8GCSqGSIb3DQEJBDEiBCAIK69pX3C3
# Pow0E8qxfFt02RzfvEMLBT2iv3+phuKJaTANBgkqhkiG9w0BAQEFAASCAgB78j6S
# 8zVHqla8ybHwhhu+awP+hy9i/GWK5v9kCF2JsRCOmCR5ALv232AEQuAXWYUYgDQe
# TL4oFkRXWAudmccI/+ZSPcNDOMpj5o59DzjN2JNVACr9lG1SVcyZIIJw6HgpBRHw
# isSbz4Jzl5Zb7C3d7baK2o2SBy5agUMR/O5xvfqQTxkMVqOWsKH9UbuymsraMCYf
# 367Ohq6xHs8AsWgxxJbTh4FLs9vVe4NIM4knzLIXyeiRYfuYLK3LGUFKcNugZnOY
# a8/7Ez3lMdsXQh0nVJy7S+bJj2eYHIEUvAwqCAApFqPE72TlFlyPHzSHU4jSMiU6
# YsTJ4ZsVpq0sYJkBZ1jThD2lwkTKMVLNl/uJ0RjjplI7bJSsYU4DJLQJmFo8eEm4
# YLYIOioIqHMiRP2++9lZ0vYUGb9AgeB6t8NxmqgnhoM3Y55OalRi5X0XjJyhUszN
# HwdMYmxxRYZUquf1bt3KGtU2mMtjJQsAt+SCrT6Km9oFzZqT4sk/Aho9f7q95sqe
# HXm+sEzciTN+VGA1iS6OpWs5nhK+HltSu7mqg9BjVcmBAvf+KNm+y1wTwBX7d4Kv
# DtrR2lQY6zebxPVbceMUyPEhJ+JVyXMPx24EWOjw1l+Y6wb/M0u/NFw3M7MpcX+q
# GFrgI0Cq9ZFhIg5Wr0ayHJySIJswSJL0AthhJA==
# SIG # End signature block
