#requires -Version 5.1
<#
.SYNOPSIS
    Offline test harness for the cloud cost, quota and waste helpers.
.DESCRIPTION
    Exercises the parsers and threshold analyzers in
    helpers/discovery/CloudCostHelpers.ps1 using canned Azure, AWS and OCI
    payloads. No cloud subscription, credentials or network access required.

    The collector layer (Get-*CostQuotaFinding) is not exercised here because it
    requires live cloud credentials; only its presence and guards are checked.
.EXAMPLE
    .\Invoke-WUGCloudCostTest.ps1
.NOTES
    Author  : jason@wug.ninja
    Requires: PowerShell 5.1+
#>
[CmdletBinding()]
param()

$script:Passed = 0
$script:Failed = 0

function Record-Test {
    param([string]$Name, [string]$Status, [string]$Detail = '')
    if ($Status -eq 'Pass') { $script:Passed++; $color = 'Green' } else { $script:Failed++; $color = 'Red' }
    Write-Host "  [$Status] $Name  $Detail" -ForegroundColor $color
}

function Invoke-Test {
    param([string]$Name, [scriptblock]$Test)
    try {
        $null = & $Test
        Record-Test -Name $Name -Status 'Pass'
    }
    catch {
        Record-Test -Name $Name -Status 'Fail' -Detail $_.Exception.Message
    }
}

function Assert-Equal {
    param($Expected, $Actual, [string]$Message)
    if ($Expected -ne $Actual) {
        throw "$(if ($Message) { $Message + ': ' })Expected '$Expected' but got '$Actual'"
    }
}

function Assert-True {
    param([bool]$Value, [string]$Message = 'Expected true but got false')
    if (-not $Value) { throw $Message }
}

$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
$repoRoot = Split-Path (Split-Path $scriptDir -Parent) -Parent
$helpersFile = Join-Path $repoRoot 'helpers\discovery\CloudCostHelpers.ps1'

Write-Host ''
Write-Host '============================================================' -ForegroundColor Cyan
Write-Host '  Cloud Cost and Quota Test Harness' -ForegroundColor Cyan
Write-Host '============================================================' -ForegroundColor Cyan

try {
    . $helpersFile
    Record-Test -Name 'Load CloudCostHelpers.ps1' -Status 'Pass'
}
catch {
    Record-Test -Name 'Load CloudCostHelpers.ps1' -Status 'Fail' -Detail $_.Exception.Message
    Write-Host 'FATAL: helpers failed to load.' -ForegroundColor Red
    return
}

Write-Host ''
Write-Host '--- Budget thresholds ---' -ForegroundColor Cyan

Invoke-Test -Name 'Spend well under budget passes' -Test {
    $f = Test-CloudBudgetStatus -Provider Azure -Scope 'Prod' -Name 'Monthly' -Limit 1000 -CurrentSpend 250
    Assert-Equal 'Pass' $f.Status
    Assert-Equal '25%' $f.Value
}

Invoke-Test -Name 'Spend at 80 percent warns' -Test {
    Assert-Equal 'Warn' (Test-CloudBudgetStatus -Provider Azure -Scope 'Prod' -Name 'Monthly' -Limit 1000 -CurrentSpend 800).Status
}

Invoke-Test -Name 'Spend over budget fails' -Test {
    $f = Test-CloudBudgetStatus -Provider Azure -Scope 'Prod' -Name 'Monthly' -Limit 1000 -CurrentSpend 1150
    Assert-Equal 'Fail' $f.Status
    Assert-Equal '115%' $f.Value
}

Invoke-Test -Name 'Forecast overrun warns even when spend is low' -Test {
    $f = Test-CloudBudgetStatus -Provider Azure -Scope 'Prod' -Name 'Monthly' -Limit 1000 -CurrentSpend 400 -ForecastSpend 1400
    Assert-Equal 'Warn' $f.Status
    Assert-True ($f.Detail -like '*Forecast 1400*') 'forecast should be reported'
}

Invoke-Test -Name 'Zero budget limit is Unknown, not divide-by-zero' -Test {
    Assert-Equal 'Unknown' (Test-CloudBudgetStatus -Provider Azure -Scope 'Prod' -Name 'Broken' -Limit 0 -CurrentSpend 10).Status
}

Write-Host ''
Write-Host '--- Quota thresholds ---' -ForegroundColor Cyan

Invoke-Test -Name 'Quota headroom passes' -Test {
    Assert-Equal 'Pass' (Test-CloudQuotaUsage -Provider Azure -Scope 'Prod' -Name 'vCPUs' -Current 10 -Limit 100).Status
}

Invoke-Test -Name 'Quota near limit warns' -Test {
    Assert-Equal 'Warn' (Test-CloudQuotaUsage -Provider Azure -Scope 'Prod' -Name 'vCPUs' -Current 85 -Limit 100).Status
}

Invoke-Test -Name 'Quota at limit fails' -Test {
    $f = Test-CloudQuotaUsage -Provider Azure -Scope 'Prod' -Name 'vCPUs' -Current 95 -Limit 100
    Assert-Equal 'Fail' $f.Status
    Assert-Equal '95%' $f.Value
}

Invoke-Test -Name 'Unlimited quota reports Info' -Test {
    Assert-Equal 'Info' (Test-CloudQuotaUsage -Provider AWS -Scope 'Acct' -Name 'Unlimited' -Current 5 -Limit 0).Status
}

Write-Host ''
Write-Host '--- Reservation expiry ---' -ForegroundColor Cyan

$now = Get-Date '2026-09-29'

Invoke-Test -Name 'Distant expiry passes' -Test {
    Assert-Equal 'Pass' (Get-CloudReservationStatus -Provider AWS -Scope 'Acct' -Name 'RI-1' -ExpiresOn $now.AddDays(200) -ReferenceTime $now).Status
}

Invoke-Test -Name 'Expiry inside 60 days warns' -Test {
    Assert-Equal 'Warn' (Get-CloudReservationStatus -Provider AWS -Scope 'Acct' -Name 'RI-2' -ExpiresOn $now.AddDays(45) -ReferenceTime $now).Status
}

Invoke-Test -Name 'Expiry inside 30 days fails' -Test {
    $f = Get-CloudReservationStatus -Provider AWS -Scope 'Acct' -Name 'RI-3' -ExpiresOn $now.AddDays(10) -ReferenceTime $now
    Assert-Equal 'Fail' $f.Status
    Assert-Equal '10 days' $f.Value
}

Invoke-Test -Name 'Missing expiry is Unknown' -Test {
    Assert-Equal 'Unknown' (Get-CloudReservationStatus -Provider AWS -Scope 'Acct' -Name 'RI-4' -ExpiresOn $null).Status
}

Write-Host ''
Write-Host '--- Azure parsers ---' -ForegroundColor Cyan

$azureDisks = @(
    [pscustomobject]@{ name = 'disk-orphan'; location = 'eastus'; sku = @{ name = 'Premium_LRS' }; properties = [pscustomobject]@{ diskState = 'Unattached'; diskSizeGB = 128 } },
    [pscustomobject]@{ name = 'disk-in-use'; location = 'eastus'; sku = @{ name = 'Premium_LRS' }; properties = [pscustomobject]@{ diskState = 'Attached'; diskSizeGB = 256 } }
)

Invoke-Test -Name 'Only unattached Azure disks are reported' -Test {
    $r = @(ConvertFrom-AzureCostResource -Kind 'Disk' -InputObject $azureDisks)
    Assert-Equal 1 $r.Count
    Assert-Equal 'disk-orphan' $r[0].Name
    Assert-Equal 128 $r[0].SizeGB
}

$azureIps = @(
    [pscustomobject]@{ name = 'ip-idle'; location = 'eastus'; properties = [pscustomobject]@{ ipAddress = '20.1.2.3'; ipConfiguration = $null } },
    [pscustomobject]@{ name = 'ip-used'; location = 'eastus'; properties = [pscustomobject]@{ ipAddress = '20.1.2.4'; ipConfiguration = [pscustomobject]@{ id = '/nic/1' } } }
)

Invoke-Test -Name 'Only unassociated Azure public IPs are reported' -Test {
    $r = @(ConvertFrom-AzureCostResource -Kind 'PublicIP' -InputObject $azureIps)
    Assert-Equal 1 $r.Count
    Assert-Equal 'ip-idle' $r[0].Name
}

$azureVms = @(
    [pscustomobject]@{ name = 'vm-stopped'; location = 'eastus'; properties = [pscustomobject]@{ instanceView = [pscustomobject]@{ statuses = @([pscustomobject]@{ code = 'PowerState/deallocated' }) } } },
    [pscustomobject]@{ name = 'vm-running'; location = 'eastus'; properties = [pscustomobject]@{ instanceView = [pscustomobject]@{ statuses = @([pscustomobject]@{ code = 'PowerState/running' }) } } }
)

Invoke-Test -Name 'Only deallocated Azure VMs are reported' -Test {
    $r = @(ConvertFrom-AzureCostResource -Kind 'VirtualMachine' -InputObject $azureVms)
    Assert-Equal 1 $r.Count
    Assert-Equal 'vm-stopped' $r[0].Name
    Assert-Equal 'deallocated' $r[0].State
}

$azureLbs = @(
    [pscustomobject]@{ name = 'lb-empty'; location = 'eastus'; properties = [pscustomobject]@{ backendAddressPools = @([pscustomobject]@{ properties = [pscustomobject]@{ backendIPConfigurations = @() } }) } },
    [pscustomobject]@{ name = 'lb-used'; location = 'eastus'; properties = [pscustomobject]@{ backendAddressPools = @([pscustomobject]@{ properties = [pscustomobject]@{ backendIPConfigurations = @([pscustomobject]@{ id = '/nic/1' }) } }) } }
)

Invoke-Test -Name 'Only empty Azure load balancers are reported' -Test {
    $r = @(ConvertFrom-AzureCostResource -Kind 'LoadBalancer' -InputObject $azureLbs)
    Assert-Equal 1 $r.Count
    Assert-Equal 'lb-empty' $r[0].Name
}

Invoke-Test -Name 'Azure usage payload becomes quota records' -Test {
    $usages = @(
        [pscustomobject]@{ name = [pscustomobject]@{ localizedValue = 'Total Regional vCPUs'; value = 'cores' }; currentValue = 90; limit = 100 },
        [pscustomobject]@{ name = [pscustomobject]@{ localizedValue = 'Virtual Machines'; value = 'vm' }; currentValue = 5; limit = 25000 }
    )
    $r = @(ConvertFrom-AzureUsageQuota -InputObject $usages -Region 'eastus')
    Assert-Equal 2 $r.Count
    Assert-Equal 'Total Regional vCPUs' $r[0].Name
    Assert-Equal 'eastus' $r[0].Region
    Assert-Equal 'Fail' (Test-CloudQuotaUsage -Provider Azure -Scope 'Prod' -Name $r[0].Name -Current $r[0].Current -Limit $r[0].Limit).Status
}

Write-Host ''
Write-Host '--- AWS parsers ---' -ForegroundColor Cyan

Invoke-Test -Name 'Only available EBS volumes are reported' -Test {
    $volumes = @(
        [pscustomobject]@{ volumeId = 'vol-aaa'; status = 'available'; size = 500; volumeType = 'gp3' },
        [pscustomobject]@{ volumeId = 'vol-bbb'; status = 'in-use'; size = 100; volumeType = 'gp3' }
    )
    $r = @(ConvertFrom-AwsCostResource -Kind 'Volume' -InputObject $volumes -Region 'us-east-1')
    Assert-Equal 1 $r.Count
    Assert-Equal 'vol-aaa' $r[0].Name
    Assert-Equal 500 $r[0].SizeGB
}

Invoke-Test -Name 'Only unassociated Elastic IPs are reported' -Test {
    $addresses = @(
        [pscustomobject]@{ publicIp = '52.1.1.1'; instanceId = $null; associationId = $null; networkInterfaceId = $null },
        [pscustomobject]@{ publicIp = '52.1.1.2'; instanceId = 'i-123'; associationId = 'eipassoc-1'; networkInterfaceId = 'eni-1' }
    )
    $r = @(ConvertFrom-AwsCostResource -Kind 'Address' -InputObject $addresses -Region 'us-east-1')
    Assert-Equal 1 $r.Count
    Assert-Equal '52.1.1.1' $r[0].Name
}

Invoke-Test -Name 'Only stopped EC2 instances are reported' -Test {
    $instances = @(
        [pscustomobject]@{ instanceId = 'i-stopped'; instanceType = 't3.large'; instanceState = [pscustomobject]@{ name = 'stopped' } },
        [pscustomobject]@{ instanceId = 'i-running'; instanceType = 't3.large'; instanceState = [pscustomobject]@{ name = 'running' } }
    )
    $r = @(ConvertFrom-AwsCostResource -Kind 'Instance' -InputObject $instances -Region 'us-east-1')
    Assert-Equal 1 $r.Count
    Assert-Equal 'i-stopped' $r[0].Name
}

Invoke-Test -Name 'Only ELBs without instances are reported' -Test {
    $lbs = @(
        [pscustomobject]@{ loadBalancerName = 'elb-empty'; instances = @() },
        [pscustomobject]@{ loadBalancerName = 'elb-used'; instances = @([pscustomobject]@{ instanceId = 'i-1' }) }
    )
    $r = @(ConvertFrom-AwsCostResource -Kind 'LoadBalancer' -InputObject $lbs -Region 'us-east-1')
    Assert-Equal 1 $r.Count
    Assert-Equal 'elb-empty' $r[0].Name
}

Invoke-Test -Name 'Reserved instances carry expiry through to findings' -Test {
    $reserved = @([pscustomobject]@{ reservedInstancesId = 'ri-1'; instanceType = 'm5.large'; instanceCount = 4; end = $now.AddDays(20) })
    $r = @(ConvertFrom-AwsCostResource -Kind 'ReservedInstance' -InputObject $reserved -Region 'us-east-1')
    Assert-Equal 1 $r.Count
    $f = Get-CloudReservationStatus -Provider AWS -Scope 'Acct' -Name $r[0].Name -ExpiresOn $r[0].ExpiresOn -ReferenceTime $now
    Assert-Equal 'Fail' $f.Status
}

Write-Host ''
Write-Host '--- OCI parsers ---' -ForegroundColor Cyan

Invoke-Test -Name 'Attached OCI volumes are excluded' -Test {
    $volumes = @(
        [pscustomobject]@{ Id = 'ocid1.volume.1'; DisplayName = 'vol-free'; LifecycleState = 'AVAILABLE'; SizeInGBs = 50 },
        [pscustomobject]@{ Id = 'ocid1.volume.2'; DisplayName = 'vol-attached'; LifecycleState = 'AVAILABLE'; SizeInGBs = 50 }
    )
    $r = @(ConvertFrom-OciCostResource -Kind 'Volume' -InputObject $volumes -Region 'us-phoenix-1' -AttachedVolumeId @('ocid1.volume.2'))
    Assert-Equal 1 $r.Count
    Assert-Equal 'vol-free' $r[0].Name
}

Invoke-Test -Name 'Only unassigned OCI public IPs are reported' -Test {
    $ips = @(
        [pscustomobject]@{ DisplayName = 'ip-free'; IpAddress = '203.0.113.5'; PrivateIpId = $null },
        [pscustomobject]@{ DisplayName = 'ip-used'; IpAddress = '203.0.113.6'; PrivateIpId = 'ocid1.privateip.1' }
    )
    $r = @(ConvertFrom-OciCostResource -Kind 'PublicIP' -InputObject $ips -Region 'us-phoenix-1')
    Assert-Equal 1 $r.Count
    Assert-Equal 'ip-free' $r[0].Name
}

Invoke-Test -Name 'Only stopped OCI instances are reported' -Test {
    $instances = @(
        [pscustomobject]@{ DisplayName = 'inst-stopped'; LifecycleState = 'STOPPED'; Shape = 'VM.Standard.E4.Flex' },
        [pscustomobject]@{ DisplayName = 'inst-running'; LifecycleState = 'RUNNING'; Shape = 'VM.Standard.E4.Flex' }
    )
    $r = @(ConvertFrom-OciCostResource -Kind 'Instance' -InputObject $instances -Region 'us-phoenix-1')
    Assert-Equal 1 $r.Count
    Assert-Equal 'inst-stopped' $r[0].Name
}

Write-Host ''
Write-Host '--- Waste findings and costing ---' -ForegroundColor Cyan

$wasteInventory = @(
    [pscustomobject]@{ Category = 'UnattachedDisk'; Name = 'disk-1'; Region = 'eastus'; SizeGB = 100 },
    [pscustomobject]@{ Category = 'PublicIP'; Name = 'ip-1'; Region = 'eastus' },
    [pscustomobject]@{ Category = 'IdleResource'; Name = 'vm-1'; Region = 'eastus'; State = 'deallocated' },
    [pscustomobject]@{ Category = 'OrphanedLoadBalancer'; Name = 'lb-1'; Region = 'eastus' }
)

Invoke-Test -Name 'Waste inventory becomes warnings' -Test {
    $f = @(Get-CloudWasteFinding -Provider Azure -Scope 'Prod' -Resource $wasteInventory)
    Assert-Equal 4 $f.Count
    Assert-Equal 4 @($f | Where-Object { $_.Status -eq 'Warn' }).Count
}

Invoke-Test -Name 'No price table means no invented cost' -Test {
    $f = @(Get-CloudWasteFinding -Provider Azure -Scope 'Prod' -Resource $wasteInventory)
    Assert-Equal 0 @($f | Where-Object { $null -ne $_.EstimatedMonthlyCost }).Count
}

Invoke-Test -Name 'Supplied rates produce cost estimates' -Test {
    $f = @(Get-CloudWasteFinding -Provider Azure -Scope 'Prod' -Resource $wasteInventory -UnitPrice @{ DiskGBMonth = 0.10; PublicIPMonth = 3.60 })
    $disk = $f | Where-Object { $_.Resource -eq 'disk-1' }
    Assert-Equal 10 $disk.EstimatedMonthlyCost
    $ip = $f | Where-Object { $_.Resource -eq 'ip-1' }
    Assert-Equal 3.6 $ip.EstimatedMonthlyCost
    $vm = $f | Where-Object { $_.Resource -eq 'vm-1' }
    Assert-True ($null -eq $vm.EstimatedMonthlyCost) 'idle compute has no flat rate'
}

Invoke-Test -Name 'Summary aggregates counts and cost' -Test {
    $f = @(Get-CloudWasteFinding -Provider Azure -Scope 'Prod' -Resource $wasteInventory -UnitPrice @{ DiskGBMonth = 0.10; PublicIPMonth = 3.60 })
    $f += Test-CloudBudgetStatus -Provider Azure -Scope 'Prod' -Name 'Monthly' -Limit 100 -CurrentSpend 150
    $summary = @(Get-CloudCostSummary -Finding $f)
    Assert-Equal 1 $summary.Count
    Assert-Equal 1 $summary[0].Fail
    Assert-Equal 4 $summary[0].Warn
    Assert-Equal 13.6 $summary[0].EstimatedMonthlyCost
}

Write-Host ''
Write-Host '--- Empty and null API results ---' -ForegroundColor Cyan

# An API that returns no rows yields $null, and @($null) collapses back to $null
# during parameter binding, so every parser must accept it.
Invoke-Test -Name 'Azure parsers accept null and empty input' -Test {
    foreach ($kind in @('Disk', 'PublicIP', 'VirtualMachine', 'LoadBalancer')) {
        Assert-Equal 0 (@(ConvertFrom-AzureCostResource -Kind $kind -InputObject $null)).Count
        Assert-Equal 0 (@(ConvertFrom-AzureCostResource -Kind $kind -InputObject @($null))).Count
        Assert-Equal 0 (@(ConvertFrom-AzureCostResource -Kind $kind -InputObject @())).Count
    }
}

Invoke-Test -Name 'AWS parsers accept null and empty input' -Test {
    foreach ($kind in @('Volume', 'Address', 'Instance', 'ReservedInstance', 'LoadBalancer')) {
        Assert-Equal 0 (@(ConvertFrom-AwsCostResource -Kind $kind -InputObject $null -Region 'us-east-1')).Count
        Assert-Equal 0 (@(ConvertFrom-AwsCostResource -Kind $kind -InputObject @($null) -Region 'us-east-1')).Count
        Assert-Equal 0 (@(ConvertFrom-AwsCostResource -Kind $kind -InputObject @() -Region 'us-east-1')).Count
    }
}

Invoke-Test -Name 'OCI parsers accept null and empty input' -Test {
    foreach ($kind in @('Volume', 'PublicIP', 'Instance', 'LoadBalancer')) {
        Assert-Equal 0 (@(ConvertFrom-OciCostResource -Kind $kind -InputObject $null)).Count
        Assert-Equal 0 (@(ConvertFrom-OciCostResource -Kind $kind -InputObject @($null))).Count
    }
}

Invoke-Test -Name 'Quota and waste helpers accept null input' -Test {
    Assert-Equal 0 (@(ConvertFrom-AzureUsageQuota -InputObject $null)).Count
    Assert-Equal 0 (@(ConvertFrom-AzureUsageQuota -InputObject @($null))).Count
    Assert-Equal 0 (@(Get-CloudWasteFinding -Provider AWS -Scope 'acct' -Resource $null)).Count
    Assert-Equal 0 (@(Get-CloudCostSummary -Finding $null)).Count
}

Write-Host ''
Write-Host '--- Monitor definitions ---' -ForegroundColor Cyan

Invoke-Test -Name 'Azure budget monitors are well formed' -Test {
    $items = @(New-CloudCostMonitorItem -Provider Azure -Scope 'Prod' -SubscriptionId 'sub-1' -BudgetName 'Monthly')
    Assert-Equal 3 $items.Count
    foreach ($item in $items) {
        Assert-Equal 'PerformanceMonitor' $item.ItemType
        Assert-Equal 'RestApi' $item.MonitorType
        Assert-True ($item.MonitorParams.RestApiUrl -like '*Microsoft.Consumption/budgets/Monthly*') 'budget URL wrong'
        Assert-True ($item.MonitorParams.RestApiJsonPath -like '$.properties.*') 'json path wrong'
    }
    Assert-True (@($items | Where-Object { $_.MonitorParams.RestApiJsonPath -eq '$.properties.currentSpend.amount' }).Count -eq 1) 'missing current spend'
}

Invoke-Test -Name 'AWS billing monitor targets us-east-1' -Test {
    $items = @(New-CloudCostMonitorItem -Provider AWS -Scope 'Acct')
    Assert-Equal 1 $items.Count
    Assert-Equal 'CloudWatch' $items[0].MonitorType
    Assert-Equal 'AWS/Billing' $items[0].MonitorParams.CloudWatchNamespace
    Assert-Equal 'us-east-1' $items[0].MonitorParams.CloudWatchRegion
    Assert-Equal 'Currency=USD' $items[0].MonitorParams.CloudWatchDimensions
}

Invoke-Test -Name 'Azure monitor requires subscription and budget' -Test {
    $threw = $false
    try { New-CloudCostMonitorItem -Provider Azure -Scope 'Prod' | Out-Null } catch { $threw = $true }
    Assert-True $threw 'expected a clear parameter error'
}

Write-Host ''
Write-Host '--- Collector guards ---' -ForegroundColor Cyan

Invoke-Test -Name 'Collectors exist' -Test {
    foreach ($name in @('Get-AzureCostQuotaFinding', 'Get-AWSCostQuotaFinding', 'Get-OCICostQuotaFinding')) {
        Assert-True ([bool](Get-Command $name -ErrorAction SilentlyContinue)) "missing collector: $name"
    }
}

Invoke-Test -Name 'Azure collector fails clearly without helpers' -Test {
    if (Get-Command Invoke-AzureREST -ErrorAction SilentlyContinue) { return }
    $threw = $false
    try { Get-AzureCostQuotaFinding -SubscriptionId 'sub-1' | Out-Null }
    catch { $threw = ($_.Exception.Message -like '*Invoke-AzureREST not available*') }
    Assert-True $threw 'expected a clear helper-missing error'
}

Invoke-Test -Name 'AWS collector fails clearly without helpers' -Test {
    if (Get-Command Invoke-AWSREST -ErrorAction SilentlyContinue) { return }
    $threw = $false
    try { Get-AWSCostQuotaFinding -Region 'us-east-1' | Out-Null }
    catch { $threw = ($_.Exception.Message -like '*Invoke-AWSREST not available*') }
    Assert-True $threw 'expected a clear helper-missing error'
}

Invoke-Test -Name 'OCI collector degrades when cmdlets are absent' -Test {
    if (Get-Command Get-OCIComputeInstancesList -ErrorAction SilentlyContinue) { return }
    $f = @(Get-OCICostQuotaFinding -CompartmentId 'ocid1.compartment.1' -CompartmentName 'Test')
    Assert-True ($f.Count -gt 0) 'expected Unknown findings, not an exception'
    Assert-True (@($f | Where-Object { $_.Status -eq 'Unknown' }).Count -gt 0) 'expected Unknown status'
}

Invoke-Test -Name 'OCI collector uses selected region and profile' -Test {
    $script:ociCostRequests = [System.Collections.ArrayList]::new()
    function Get-OCIComputeVolumeAttachmentsList { [CmdletBinding()] param($CompartmentId, $Region, $ConfigFile, $Profile) [void]$script:ociCostRequests.Add($PSBoundParameters) }
    function Get-OCIBlockstorageVolumesList { [CmdletBinding()] param($CompartmentId, $Region, $ConfigFile, $Profile) [void]$script:ociCostRequests.Add($PSBoundParameters) }
    function Get-OCIVirtualNetworkPublicIpsList { [CmdletBinding()] param($CompartmentId, $Region, $ConfigFile, $Profile, $Scope) [void]$script:ociCostRequests.Add($PSBoundParameters) }
    function Get-OCIComputeInstancesList { [CmdletBinding()] param($CompartmentId, $Region, $ConfigFile, $Profile) [void]$script:ociCostRequests.Add($PSBoundParameters) }
    function Get-OCILoadBalancerLoadBalancersList { [CmdletBinding()] param($CompartmentId, $Region, $ConfigFile, $Profile) [void]$script:ociCostRequests.Add($PSBoundParameters) }
    $findings = @(Get-OCICostQuotaFinding -CompartmentId 'test-compartment' -Region 'eu-test-1' -ConfigFile 'test-config' -Profile 'test-profile')
    Assert-Equal 5 $script:ociCostRequests.Count 'all collectors must be called'
    foreach ($request in $script:ociCostRequests) {
        Assert-True ($request.CompartmentId -eq 'test-compartment' -and $request.Region -eq 'eu-test-1' -and
            $request.ConfigFile -eq 'test-config' -and $request.Profile -eq 'test-profile') 'OCI collector lost the selected scope'
    }
    Assert-True (@($findings | Where-Object { $_.Status -eq 'Unknown' }).Count -eq 0) 'fixture queries must not fail'
}

Write-Host ''
Write-Host '--- Dashboard ---' -ForegroundColor Cyan

Invoke-Test -Name 'Dashboard renders with shared template' -Test {
    $out = Join-Path $env:TEMP "cloudcost-test-$([guid]::NewGuid().ToString('N').Substring(0,8)).html"
    try {
        $f = @(Get-CloudWasteFinding -Provider Azure -Scope 'Prod' -Resource $wasteInventory)
        $f += Test-CloudBudgetStatus -Provider Azure -Scope 'Prod' -Name 'Monthly' -Limit 100 -CurrentSpend 150
        Export-CloudCostDashboard -Finding $f -OutputPath $out -RepoRoot $repoRoot | Out-Null
        Assert-True (Test-Path -LiteralPath $out) 'dashboard not created'
        $html = Get-Content -LiteralPath $out -Raw
        Assert-True ($html -match 'WhatsUpGoldPS') 'branding missing'
        Assert-True ($html -match 'Cloud Cost and Quota') 'title missing'
        Assert-Equal 0 ([regex]::Matches($html, 'replace\w+Here')).Count 'unreplaced placeholders'
    }
    finally {
        Remove-Item -LiteralPath $out -Force -ErrorAction SilentlyContinue
    }
}

Invoke-Test -Name 'Empty finding set fails clearly' -Test {
    $threw = $false
    try { Export-CloudCostDashboard -Finding @() | Out-Null } catch { $threw = $true }
    Assert-True $threw 'expected an error for empty input'
}

Write-Host ''
Write-Host '============================================================' -ForegroundColor Cyan
Write-Host "  Passed: $script:Passed   Failed: $script:Failed" -ForegroundColor $(if ($script:Failed -eq 0) { 'Green' } else { 'Red' })
Write-Host '============================================================' -ForegroundColor Cyan

if ($script:Failed -gt 0) { exit 1 }

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAV6F0+HIZRi7tA
# 8Vd+z0qBUX5T0IIk5TR2SGmPayJIG6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDB
# ZrMK3hpSEQN4xxpBav04Iuuzmz7ssv3zh1lQFgX15DANBgkqhkiG9w0BAQEFAASC
# AgB+7AFNT+sVuAJOg8ZDvOcssDHV4U75Y459z9r/5gas8470om9mxq/lAfuIhT5s
# TC0TLJnMVSWPa/sccFpFS7qTAs6hNX4HZU3pQbFHwApLAyBEfY6+cjMnEv4Dk0Yk
# 8bFM8czqHSATgm8JLdaq3wQSs/WPGs8CF+DCRQ+q+KZ/fDozuj09WVT8ggwXBv4g
# z7gb6TWBp0LjAl4HGuXw277wFEcQiX/ONtTsiS3mncvt3xmirebexSEf/Zekv0ht
# f3bmGB8m1TOP8hV3DTCj09VoWV5Aevy8RFIeoRGgwzbDYkghHgDwQ5v4G97BSGN5
# Ihe4jbTqMhirGA0k9gOxvnmL3hRCmPD8LGieKy7104Lvgh4xnhRdSa0E+T6ksDUq
# Alr/4nPpzl2+Enlunc2npeYidCZzMfWslciiD2SDulfMhHtPgSA+iM8m5vChPgIo
# TCyfZj4JcxVKwj0pfarkCHLpiVYxBTMCIRvFOwQwJbAepdIyVc6CpDmRJvaJB4pS
# r80BCplYUqo0nWiqH3/KUs8/i5y7fDpkLQF/SCKuL1G5iqUgtN7nZ3L5zJWBlgFD
# a3xqjPVQnLRpCP26jTOY0FJIfxAW/OJsvMBGOL6b4JwBqe/7U9vOLHx4BNTHIguR
# lGIC+pZf1fQ3NejOwooFp/UhgO6+ch/uG7a1hY0wjr7iSqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDEyMDE3MjdaMC8GCSqGSIb3DQEJBDEiBCA1vWBhSjyj
# MWXkAlTODqb/N9Fy2PGq8hKNpSXC9nAIqjANBgkqhkiG9w0BAQEFAASCAgBPAjC/
# jRSN07pglB+x8vSPxSyaZMT3ij89lKWgizIUnSHwmo+2IMeLrdPlmrX4vlCrEgVW
# 3/VwU0l10ZhTUNI3b4h54IQ6TcZDuY2v4DFC5li7rMNclA/N6MA2X9xhkwVPEWkq
# 8p8g1+B6/sxTN4jmVuaLypPjMZCB9r2eO0Y+jsoflo88iu7uehm7JDK/MsPl79SW
# tHTnjanUsmKtdCUIEVDgCg+Zp/+kF81OgDAZeZrnkNvTMNDx6zBBVlQFGtHUJPmq
# iBjXEDLvGFA+P4Udqhxd0fsUbS3IGjvVDFoR6m4hm/pNN9xq8RhftLgR8aeI1s6S
# 2eP4JV9pFM9FgWFT600TS+QZhGAyEXTdR5wu5P3U5A2avnSMoFeuI7fIfLGaKQh8
# 8IxooTVPXeVCHy06ekigCJLIdnyRKcLoMqViEPERdOWJ9orC1Xp54pBhPMgJKQ9d
# DKc43EJr4jgZNLkzsJdb7p3P/nNp7XjZXvDhSnC+sCLST9c1FKbtAg+poEaUYaz9
# s6Q4c7rKhNj8PO5rhCSl/vmuKA2G4wUkNp6o5ktUlamQUr8/DW1UoC8uU2shW8LB
# MkINO19AmSz+i7ho1gtE3UD7KZflV2/bQhVXm7c2F/B1cC0h08c2ehTiVnjIX5VY
# Sbt01C99mezZcDT005i3XIG7az4ip9MYaKlCRQ==
# SIG # End signature block
