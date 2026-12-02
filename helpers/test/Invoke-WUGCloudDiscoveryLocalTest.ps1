$ErrorActionPreference = 'Stop'
$root = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
$script:providers = @{}
$script:requests = @()
$script:mode = 'normal'

function Register-DiscoveryProvider {
    param($Name, $MatchAttribute, $AuthType, $DefaultPort, $DefaultProtocol, $IgnoreCertErrors, $DiscoverScript)
    $script:providers[$Name] = $DiscoverScript
}
function New-DiscoveredItem {
    param($Name, $ItemType, $MonitorType, $MonitorParams, $UniqueKey, $Attributes, $Tags)
    [pscustomobject]@{ Name = $Name; ItemType = $ItemType; MonitorType = $MonitorType; MonitorParams = $MonitorParams; UniqueKey = $UniqueKey; Attributes = $Attributes; Tags = $Tags }
}
function Assert-CloudTest {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

. (Join-Path $root 'helpers\discovery\DiscoveryProvider-GCP.ps1')
. (Join-Path $root 'helpers\discovery\DiscoveryProvider-Azure.ps1')
. (Join-Path $root 'helpers\discovery\DiscoveryProvider-AWS.ps1')
. (Join-Path $root 'helpers\discovery\DiscoveryProvider-OCI.ps1')

function Invoke-RestMethod {
    param($Uri, $Headers, $Method)
    if ($Method -ne 'GET') { throw 'Unexpected non-GET cloud call' }
    $script:requests += $Uri
    $kind = if ($Uri -match 'aggregated/instances') { 'compute#instanceAggregatedList' }
        elseif ($Uri -match 'sqladmin') { 'sql#instancesList' }
        else { 'compute#forwardingRuleAggregatedList' }
    $second = $Uri -match 'pageToken='
    if ($script:mode -eq 'error' -and $second -and $Uri -match $script:failureEndpoint) { throw 'mock API failure' }
    $token = if ($second) { $null } else { 'next+/=' }
    if ($script:mode -eq 'repeat') { $token = 'same' }
    if ($script:mode -eq 'unreachable') { return [pscustomobject]@{ kind = $kind; unreachables = @('zones/unavailable') } }
    if ($script:mode -eq 'truncated') { return [pscustomobject]@{ kind = $kind; truncated = $true } }
    if ($script:mode -eq 'sqlwarning' -and $Uri -match 'sqladmin') { return [pscustomobject]@{ kind = $kind; warnings = @([pscustomobject]@{ code = 'REGION_UNREACHABLE' }) } }
    if ($script:mode -eq 'badtoken') { return [pscustomobject]@{ kind = $kind; nextPageToken = 123 } }
    if ($script:mode -eq 'baditems') { return [pscustomobject]@{ kind = $kind; items = 'not a collection' } }
    if ($script:mode -eq 'badkind') { return [pscustomobject]@{ kind = 'unexpected' } }
    if ($script:mode -eq 'emptyfirst' -and -not $second) {
        return [pscustomobject]@{ kind = $kind; nextPageToken = $token; warning = [pscustomobject]@{ code = 'NO_RESULTS_ON_PAGE' } }
    }
    if ($script:mode -eq 'warning') {
        return [pscustomobject]@{ kind = $kind; items = [pscustomobject]@{ 'zones/z1' = [pscustomobject]@{ warning = [pscustomobject]@{ code = 'PERMISSION_DENIED' } } } }
    }
    $suffix = if ($second) { '2' } else { '1' }
    if ($Uri -match 'aggregated/instances') {
        $vm = [pscustomobject]@{ name = "vm$suffix"; id = $suffix; zone = 'zones/z1'; machineType = 'types/t1'; selfLink = 'https://example.invalid/vm' }
        return [pscustomobject]@{ kind = $kind; items = [pscustomobject]@{ 'zones/z1' = [pscustomobject]@{ instances = @($vm) } }; nextPageToken = $token }
    }
    if ($Uri -match 'sqladmin') {
        $sql = [pscustomobject]@{ name = "sql$suffix"; state = 'RUNNABLE'; settings = [pscustomobject]@{} }
        return [pscustomobject]@{ kind = $kind; items = @($sql); nextPageToken = $token }
    }
    if ($Uri -match 'aggregated/forwardingRules') {
        if ($script:mode -eq 'regions') {
            $rules = @(
                [pscustomobject]@{ name = 'shared'; region = 'regions/r1'; selfLink = 'https://example.invalid/r1' },
                [pscustomobject]@{ name = 'shared'; region = 'regions/r2'; selfLink = 'https://example.invalid/r2' }
            )
            return [pscustomobject]@{ kind = $kind; items = [pscustomobject]@{
                'regions/r1' = [pscustomobject]@{ forwardingRules = @($rules[0]) }
                'regions/r2' = [pscustomobject]@{ forwardingRules = @($rules[1]) }
            } }
        }
        $rule = [pscustomobject]@{ name = "rule$suffix"; selfLink = 'https://example.invalid/rule' }
        return [pscustomobject]@{ kind = $kind; items = [pscustomobject]@{ 'regions/r1' = [pscustomobject]@{ forwardingRules = @($rule) } }; nextPageToken = $token }
    }
    throw "Unexpected URL: $Uri"
}

$gcpContext = [pscustomobject]@{ Credential = @{ AccessToken = 'mock'; Project = 'project-a' }; DeviceIP = 'project-a'; Options = @{ RequireCompletePush = $true } }
$items = @(& $script:providers.GCP $gcpContext)
Assert-CloudTest ($items.Count -eq 6) 'GCP must include both pages of all three collections'
Assert-CloudTest (@($script:requests | Where-Object { $_ -match 'pageToken=next%2B%2F%3D' }).Count -eq 3) 'GCP must encode and follow each token'
$script:mode = 'regions'
$regionalItems = @(& $script:providers.GCP $gcpContext | Where-Object { $_.Attributes['GCP.DeviceType'] -eq 'ForwardingRule' })
Assert-CloudTest ($regionalItems.Count -eq 2 -and $regionalItems[0].UniqueKey -ne $regionalItems[1].UniqueKey) 'Regional forwarding rules must have distinct discovery keys.'
$planItems = @(
    [pscustomobject]@{ Name = 'sql health'; ItemType = 'ActiveMonitor'; Attributes = @{ 'GCP.Project' = 'project-a'; 'GCP.DeviceType' = 'CloudSQL'; 'GCP.SQLName' = 'shared' } },
    [pscustomobject]@{ Name = 'sql health'; ItemType = 'ActiveMonitor'; Attributes = @{ 'GCP.Project' = 'project-b'; 'GCP.DeviceType' = 'CloudSQL'; 'GCP.SQLName' = 'shared' } },
    [pscustomobject]@{ Name = 'fwd health 1'; ItemType = 'ActiveMonitor'; Attributes = $regionalItems[0].Attributes },
    [pscustomobject]@{ Name = 'fwd health 2'; ItemType = 'ActiveMonitor'; Attributes = $regionalItems[1].Attributes },
    [pscustomobject]@{ Name = 'vm health 1'; ItemType = 'ActiveMonitor'; Attributes = @{ 'GCP.Project' = 'project-a'; 'GCP.DeviceType' = 'VM'; 'GCP.VMId' = '100'; 'GCP.VMName' = 'vm' } },
    [pscustomobject]@{ Name = 'vm health 2'; ItemType = 'ActiveMonitor'; Attributes = @{ 'GCP.Project' = 'project-b'; 'GCP.DeviceType' = 'VM'; 'GCP.VMId' = '100'; 'GCP.VMName' = 'vm' } }
)
$devicePlan = Get-GCPDiscoveryDevicePlan -Plan $planItems
Assert-CloudTest ($devicePlan.Count -eq 6 -and $devicePlan['project-a:sql:shared'].Items.Count -eq 1 -and
    $devicePlan['project-b:sql:shared'].Items.Count -eq 1 -and $devicePlan['project-a:fwd:r1:shared'].Items.Count -eq 1 -and
    $devicePlan['project-a:fwd:r2:shared'].Items.Count -eq 1 -and $devicePlan['project-a:vm:100'].Items.Count -eq 1 -and
    $devicePlan['project-b:vm:100'].Items.Count -eq 1) 'GCP device plans must keep projects and regions separate.'
$failed = $false
try { Assert-GCPDiscoveryMonitorNames -Plan $planItems } catch { $failed = $_.Exception.Message -match 'ambiguous' }
Assert-CloudTest $failed 'GCP must reject duplicate monitor names before WUG writes.'
Assert-GCPDiscoveryMonitorNames -Plan @($planItems[0], $planItems[2], $planItems[3])
$badItem = [pscustomobject]@{ Attributes = @{ 'GCP.DeviceType' = 'CloudSQL'; 'GCP.SQLName' = 'shared' } }
$failed = $false
try { $null = Get-GCPDiscoveryDevicePlan -Plan @($badItem) } catch { $failed = $true }
Assert-CloudTest $failed 'GCP device plans must reject missing project identities.'
$wugItems = @(
    [pscustomobject]@{
        Name = 'VM health'; ProviderName = 'GCP'; DeviceIP = 'project-a'; ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'
        UniqueKey = 'GCP:project-a:vm:100:active:health'
        MonitorParams = @{ RestApiUrl = 'https://untrusted.invalid/credential' }
        Attributes = @{ 'GCP.Project' = 'project-a'; 'GCP.DeviceType' = 'VM'; 'GCP.VMId' = '100'; 'GCP.VMName' = 'vm'; 'GCP.Zone' = 'us-east1-b' }
    },
    [pscustomobject]@{
        Name = 'SQL health'; ProviderName = 'GCP'; DeviceIP = 'project-b'; ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'
        UniqueKey = 'GCP:project-b:sql:database:active:health'; MonitorParams = @{}
        Attributes = @{ 'GCP.Project' = 'project-b'; 'GCP.DeviceType' = 'CloudSQL'; 'GCP.SQLName' = 'database'; 'GCP.IPAddress' = '192.0.2.50' }
    }
)
$wugPlan = @(Get-GCPWUGDevicePlan -Plan $wugItems)
Assert-CloudTest ($wugPlan.Count -eq 2 -and $wugPlan[0].Address -eq '0.0.0.0' -and
    $wugPlan[1].Address -eq '192.0.2.50' -and $wugPlan[0].WUGName -ne $wugPlan[1].WUGName -and
    $wugPlan[0].Items[0].MonitorParams.RestApiUrl -ceq 'https://compute.googleapis.com/compute/v1/projects/project-a/zones/us-east1-b/instances/vm' -and
    $wugPlan[1].Items[0].MonitorParams.RestApiUrl -ceq 'https://sqladmin.googleapis.com/v1/projects/project-b/instances/database' -and
    $wugPlan[0].Items[0].MonitorParams.RestApiUseAnonymous -ceq '0') 'GCP WUG plan must use separate identities and canonical credential-backed endpoints.'
$failed = $false
try { $null = @(Get-GCPWUGDevicePlan -Plan @($wugItems[0], $wugItems[0])) } catch { $failed = $true }
Assert-CloudTest $failed 'GCP WUG plans must reject duplicated health identities.'
$invalidItem = $wugItems[0].PSObject.Copy()
$invalidItem.UniqueKey = 'GCP:project-a:vm:200:active:health'
$failed = $false
try { $null = @(Get-GCPWUGDevicePlan -Plan @($invalidItem)) } catch { $failed = $true }
Assert-CloudTest $failed 'GCP WUG plans must reject mismatched health identities.'
$invalidItem = $wugItems[0].PSObject.Copy()
$invalidItem.Attributes = $wugItems[0].Attributes.Clone()
$invalidItem.Attributes['GCP.IPAddress'] = '2001:db8::1'
$failed = $false
try { $null = @(Get-GCPWUGDevicePlan -Plan @($invalidItem)) } catch { $failed = $_.Exception.Message -match 'IPv4' }
Assert-CloudTest $failed 'GCP WUG plans must reject IPv6 before monitor creation because device templates require IPv4.'
& {
    . (Join-Path $root 'helpers\discovery\DiscoveryHelpers.ps1')
    . (Join-Path $root 'helpers\discovery\DiscoveryProvider-GCP.ps1')
    $previousBaseUri = $global:WhatsUpServerBaseURI
    $global:WhatsUpServerBaseURI = 'https://wug.invalid'
    $global:GCPProvisionFixture = @{
        Devices = [System.Collections.Generic.List[object]]::new()
        Monitors = @{}; Credentials = @{}; Assignments = @{}
        Writes = 0; AuthType = '1'; FailInventory = $false; BadPaging = $false
    }
    function Get-WUGMonitorLibraryMap {
        param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames)
        if ($Type -ne 'active' -or -not $AsObject -or -not $RejectDuplicateNames) { throw 'Unexpected monitor read.' }
        return $global:GCPProvisionFixture.Monitors
    }
    function Add-WUGActiveMonitor {
        [CmdletBinding(SupportsShouldProcess = $true)]
        param($Type, $Name, $RestApiUrl, $RestApiMethod, $RestApiTimeoutMs, $RestApiUseAnonymous,
            $RestApiComparisonList, $RestApiDownIfResponseCodeIsIn)
        $id = 100 + $global:GCPProvisionFixture.Monitors.Count
        $bags = @(
            @{ name = 'MonRestApi:RestUrl'; value = [string]$RestApiUrl }
            @{ name = 'MonRestApi:HttpMethod'; value = [string]$RestApiMethod }
            @{ name = 'MonRestApi:HttpTimeoutMs'; value = [string]$RestApiTimeoutMs }
            @{ name = 'MonRestApi:IgnoreCertErrors'; value = '0' }
            @{ name = 'MonRestApi:UseAnonymousAccess'; value = [string]$RestApiUseAnonymous }
            @{ name = 'MonRestApi:CustomHeader'; value = '' }
            @{ name = 'MonRestApi:DownIfResponseCodeIsIn'; value = [string]$RestApiDownIfResponseCodeIsIn }
            @{ name = 'MonRestApi:ComparisonList'; value = [string]$RestApiComparisonList }
            @{ name = 'Cred:Type'; value = '8192' }
        ) | ForEach-Object { [pscustomobject]$_ }
        $global:GCPProvisionFixture.Monitors[$Name] = [pscustomobject]@{
            id = $id; name = $Name; propertyBags = @($bags)
            monitorTypeInfo = [pscustomobject]@{ baseType = 'active'; classId = 'f0610672-d515-4268-bd21-ac5ebb1476ff' }
        }
        $global:GCPProvisionFixture.Writes++
        return $id
    }
    function Add-WUGDeviceTemplate {
        [CmdletBinding(SupportsShouldProcess = $true)]
        param($displayName, $DeviceAddress, $Hostname, $Attributes, [switch]$NoDefaultActiveMonitor)
        $id = 200 + $global:GCPProvisionFixture.Devices.Count
        $marker = @($Attributes | Where-Object { $_.name -eq 'DiscoveryHelper.GCP.Identity' })[0].value
        $global:GCPProvisionFixture.Devices.Add([pscustomobject]@{ id = $id; name = $displayName; networkAddress = $DeviceAddress; marker = $marker })
        $global:GCPProvisionFixture.Writes++
        return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = $id }) }
    }
    function Get-WUGAPIResponse {
        [CmdletBinding()]
        param($Uri, $Method, $Body, $MaxRetries)
        if ($Uri -notlike 'https://wug.invalid/api/v1/*') { throw 'Unexpected network request.' }
        if ($Uri -like '*/credentials/77?view=details' -and $Method -eq 'GET') {
            return [pscustomobject]@{ data = [pscustomobject]@{
                id = '77'; type = 'rest api'; propertyBags = @([pscustomobject]@{ name = 'CredRestAPI:Authtype'; value = $global:GCPProvisionFixture.AuthType })
            } }
        }
        if ($Uri -like '*/device-groups/-1/devices/-?*' -and $Method -eq 'GET') {
            if ($global:GCPProvisionFixture.FailInventory) { throw 'Fixture inventory read failed.' }
            $rows = @($global:GCPProvisionFixture.Devices.ToArray())
            $size = if ($global:GCPProvisionFixture.BadPaging) { $rows.Count + 1 } else { $rows.Count }
            return [pscustomobject]@{ data = [pscustomobject]@{ devices = $rows }; paging = [pscustomobject]@{ size = $size } }
        }
        if ($Uri -match '/devices/(\d+)/attributes/-\?' -and $Method -eq 'GET') {
            $id = [int]$Matches[1]
            $device = @($global:GCPProvisionFixture.Devices | Where-Object { $_.id -eq $id })[0]
            $rows = @([pscustomobject]@{ name = 'DiscoveryHelper.GCP.Identity'; value = $device.marker })
            return [pscustomobject]@{ data = $rows; paging = [pscustomobject]@{ size = $rows.Count } }
        }
        if ($Uri -match '/devices/(\d+)/credentials/-' ) {
            $id = [int]$Matches[1]
            if ($Method -eq 'PUT') {
                $global:GCPProvisionFixture.Credentials[$id] = [string](ConvertFrom-Json -InputObject $Body)
                $global:GCPProvisionFixture.Writes++
                return [pscustomobject]@{ data = [pscustomobject]@{ successful = 1 } }
            }
            $rows = @()
            if ($global:GCPProvisionFixture.Credentials.ContainsKey($id)) {
                $rows = @([pscustomobject]@{ id = $global:GCPProvisionFixture.Credentials[$id] })
            }
            return [pscustomobject]@{ data = $rows }
        }
        if ($Uri -match '/devices/(\d+)/monitors/-') {
            $id = [int]$Matches[1]
            if ($Method -eq 'POST') {
                $request = ConvertFrom-Json -InputObject $Body
                $monitor = @($global:GCPProvisionFixture.Monitors.Values | Where-Object { $_.id -eq [int]$request.monitorTypeId })[0]
                $global:GCPProvisionFixture.Assignments[$id] = [pscustomobject]@{
                    id = 300 + $id; monitorTypeId = $monitor.id; monitorTypeName = $monitor.name
                    enabled = $request.enabled; active = $request.active
                }
                $global:GCPProvisionFixture.Writes++
                return [pscustomobject]@{ data = [pscustomobject]@{ successful = 1 } }
            }
            $rows = @()
            if ($global:GCPProvisionFixture.Assignments.ContainsKey($id)) { $rows = @($global:GCPProvisionFixture.Assignments[$id]) }
            return [pscustomobject]@{ data = $rows; paging = [pscustomobject]@{ size = $rows.Count } }
        }
        throw "Unexpected WUG request: $Method $Uri"
    }
    try {
        $result = Invoke-GCPWUGProvision -Plan $wugItems -WUGRestCredentialId 77 -Confirm:$false
        Assert-CloudTest ($result.DevicesCreated -eq 2 -and $result.MonitorsCreated -eq 2 -and $result.AssignmentsCreated -eq 2) 'GCP provisioning did not create and verify the full plan.'
        $writes = $global:GCPProvisionFixture.Writes
        $result = Invoke-GCPWUGProvision -Plan $wugItems -WUGRestCredentialId 77 -Confirm:$false
        Assert-CloudTest ($global:GCPProvisionFixture.Writes -eq $writes -and $result.DevicesCreated -eq 0 -and $result.AssignmentsCreated -eq 0) 'GCP provisioning must be idempotent.'
        $assignment = $global:GCPProvisionFixture.Assignments[200]
        $assignment.enabled = $false
        $failed = $false
        try { $null = Invoke-GCPWUGProvision -Plan $wugItems -WUGRestCredentialId 77 -Confirm:$false } catch { $failed = $true }
        Assert-CloudTest ($failed -and $global:GCPProvisionFixture.Writes -eq $writes) 'GCP must reject disabled existing assignments before writes.'
        $assignment.enabled = $true
        $assignment.active.comment = 'unowned'
        $failed = $false
        try { $null = Invoke-GCPWUGProvision -Plan $wugItems -WUGRestCredentialId 77 -Confirm:$false } catch { $failed = $true }
        Assert-CloudTest ($failed -and $global:GCPProvisionFixture.Writes -eq $writes) 'GCP must reject unowned assignments before writes.'
        $assignment.active.comment = $wugPlan[0].OwnershipMarker
        $global:GCPProvisionFixture.Credentials[200] = '78'
        $failed = $false
        try { $null = Invoke-GCPWUGProvision -Plan $wugItems -WUGRestCredentialId 77 -Confirm:$false } catch { $failed = $true }
        Assert-CloudTest ($failed -and $global:GCPProvisionFixture.Writes -eq $writes) 'GCP must not replace an existing device credential.'
        $global:GCPProvisionFixture.Credentials[200] = '77'
        $monitor = $global:GCPProvisionFixture.Monitors[$wugPlan[0].Items[0].Name]
        $urlBag = @($monitor.propertyBags | Where-Object { $_.name -eq 'MonRestApi:RestUrl' })[0]
        $url = $urlBag.value
        $urlBag.value = 'https://unexpected.invalid/'
        $failed = $false
        try { $null = Invoke-GCPWUGProvision -Plan $wugItems -WUGRestCredentialId 77 -Confirm:$false } catch { $failed = $true }
        Assert-CloudTest ($failed -and $global:GCPProvisionFixture.Writes -eq $writes) 'GCP must reject conflicting monitor definitions before writes.'
        $urlBag.value = $url
        $device = $global:GCPProvisionFixture.Devices[0]
        $marker = $device.marker
        $device.marker = 'unowned'
        $failed = $false
        try { $null = Invoke-GCPWUGProvision -Plan $wugItems -WUGRestCredentialId 77 -Confirm:$false } catch { $failed = $true }
        Assert-CloudTest ($failed -and $global:GCPProvisionFixture.Writes -eq $writes) 'GCP must reject unowned device name conflicts before writes.'
        $device.marker = $marker
        $global:GCPProvisionFixture.AuthType = '0'
        $failed = $false
        try { $null = Invoke-GCPWUGProvision -Plan $wugItems -WUGRestCredentialId 77 -Confirm:$false } catch { $failed = $_.Exception.Message -match 'OAuth2 REST credential' }
        Assert-CloudTest ($failed -and $global:GCPProvisionFixture.Writes -eq $writes) 'GCP must reject non-OAuth credentials before writes.'
        $global:GCPProvisionFixture.AuthType = '1'
        $global:GCPProvisionFixture.BadPaging = $true
        $failed = $false
        try { $null = Invoke-GCPWUGProvision -Plan $wugItems -WUGRestCredentialId 77 -Confirm:$false } catch { $failed = $true }
        Assert-CloudTest ($failed -and $global:GCPProvisionFixture.Writes -eq $writes) 'GCP must reject inconsistent WUG inventory pages before writes.'
        $global:GCPProvisionFixture.BadPaging = $false
        $global:GCPProvisionFixture.FailInventory = $true
        $failed = $false
        try { $null = Invoke-GCPWUGProvision -Plan $wugItems -WUGRestCredentialId 77 -Confirm:$false } catch { $failed = $true }
        Assert-CloudTest ($failed -and $global:GCPProvisionFixture.Writes -eq $writes) 'GCP must reject failed WUG inventory reads before writes.'
    }
    finally {
        $global:WhatsUpServerBaseURI = $previousBaseUri
        Remove-Variable -Name GCPProvisionFixture -Scope Global
    }
}
foreach ($mode in @('repeat', 'unreachable', 'warning', 'truncated', 'badtoken', 'baditems', 'badkind', 'sqlwarning')) {
    $script:mode = $mode
    $failed = $false
    try { $null = @(& $script:providers.GCP $gcpContext) } catch { $failed = $true }
    Assert-CloudTest $failed "GCP must reject incomplete discovery: $mode"
}
$script:mode = 'emptyfirst'
$items = @(& $script:providers.GCP $gcpContext)
Assert-CloudTest ($items.Count -eq 3) 'GCP must follow tokens on empty pages'
foreach ($endpoint in @('aggregated/instances', 'sqladmin', 'aggregated/forwardingRules')) {
    $script:mode = 'error'
    $script:failureEndpoint = $endpoint
    $result = @()
    $failed = $false
    try { $result = @(& $script:providers.GCP $gcpContext) } catch { $failed = $true }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "GCP must reject partial results after a $endpoint page fails"
}
$script:mode = 'normal'
$mismatchedContext = [pscustomobject]@{ Credential = @{ AccessToken = 'mock'; Project = 'project-a' }; DeviceIP = 'project-b'; Options = @{ RequireCompletePush = $true } }
$failed = $false
try { $null = @(& $script:providers.GCP $mismatchedContext) } catch { $failed = $true }
Assert-CloudTest $failed 'GCP must reject a mismatched project'
$gcpSetupSource = Get-Content (Join-Path $root 'helpers\discovery\Setup-GCP-Discovery.ps1') -Raw
Assert-CloudTest ($gcpSetupSource.Contains('Options          = @{ RequireCompletePush = $true }') -and $gcpSetupSource.Contains('$projPlan = @(& $provider.DiscoverScript $ctx)')) 'GCP strict runner push must use completeness checks and propagate provider failures instead of accepting a partial multi-project plan'
$script:mode = 'error'
$script:failureEndpoint = 'sqladmin'
$legacyContext = [pscustomobject]@{ Credential = @{ AccessToken = 'mock'; Project = 'project-a' }; DeviceIP = 'project-a'; Options = @{} }
$items = @(& $script:providers.GCP $legacyContext)
Assert-CloudTest ($items.Count -eq 5) 'Legacy GCP discovery must retain successful pages after a later page fails'

function Connect-AWSProfile { param($AccessKey, $SecretKey, $Region) }
function Get-AWSRegionList { throw 'mock region enumeration failure' }
function Connect-AWSProfileREST { param($AccessKey, $SecretKey, $Region) }
function Get-AWSEC2InstancesREST {
    param($Region)
    [pscustomobject]@{
        InstanceId = 'i-rest-1'; Name = 'vm-rest'; State = 'running'; PublicIP = '10.0.0.2'
        PrivateIP = '10.0.0.2'; AvailabilityZone = 'us-east-1a'; InstanceType = 't3.small'
        Platform = 'Linux'; VpcId = 'vpc-1'
    }
}
function Get-AWSRDSInstancesREST { param($Region) }
function Get-AWSLoadBalancersREST { param($Region) }
function Get-AWSEC2Instances {
    param($Region)
    [pscustomobject]@{
        InstanceId = 'i-1'; Name = 'vm1'; State = 'running'; PublicIP = 'N/A'
        PrivateIP = '10.0.0.1'; AvailabilityZone = 'us-east-1a'; InstanceType = 't3.small'
        Platform = 'Linux'; VpcId = 'vpc-1'
    }
}
function Get-AWSRDSInstances { param($Region) }
function Get-AWSLoadBalancers { param($Region) }
$awsContext = [pscustomobject]@{
    Credential = @{ AccessKey = 'mock'; SecretKey = 'mock'; UseRestApi = $false }
    DeviceIP = 'all'
    Options = @{ RequireCompletePush = $true }
}
$failed = $false
try { $null = @(& $script:providers.AWS $awsContext) } catch { $failed = $_.Exception.Message -match 'Could not enumerate enabled regions' }
Assert-CloudTest $failed 'Strict AWS discovery must reject failed enabled-region enumeration instead of falling back to one region'
$awsRestContext = [pscustomobject]@{
    Credential = @{ AccessKey = 'mock'; SecretKey = 'mock'; UseRestApi = $true }
    DeviceIP = 'us-east-1'
    Options = @{ RequireCompletePush = $true }
}
$items = @(& $script:providers.AWS $awsRestContext)
Assert-CloudTest ($items.Count -gt 0) 'Strict AWS REST discovery must accept complete paginated inventory for its supported resource types'
$awsLegacyContext = [pscustomobject]@{
    Credential = @{ AccessKey = 'mock'; SecretKey = 'mock'; UseRestApi = $false }
    DeviceIP = 'all'
    Options = @{}
}
$items = @(& $script:providers.AWS $awsLegacyContext)
Assert-CloudTest ($items.Count -gt 0) 'Legacy AWS discovery must preserve its fallback to the connected region'

function Connect-AzureServicePrincipalREST { param($TenantId, $ApplicationId, $ClientSecret) }
function Get-AzureSubscriptionsREST { [pscustomobject]@{ State = 'Enabled'; SubscriptionId = 'sub'; SubscriptionName = 'subscription' } }
function Get-AzureSubscriptionResourcesREST { param($SubscriptionId) }
function Get-AzureNetworkDataREST { param($SubscriptionId) @{ VMIPs = @{}; PIPs = @{}; LBIPs = @{} } }
function Get-AzureResourceGroupsREST { param($SubscriptionId) }
function Invoke-AzureREST {
    param($Uri, $Method = 'GET', $Body, $ApiVersion)
    if ($Method -ne 'GET' -or $Body) {
        $script:mutations++
        throw 'Azure discovery attempted a resource mutation'
    }
    $script:requests += $Uri
    if ($script:mode -eq 'budget-error' -and $Uri -match '/budgets\?') { throw 'Synthetic budget failure.' }
    if ($script:mode -eq 'budget-duplicate' -and $Uri -match '/budgets\?') {
        return @([pscustomobject]@{ name = 'same' }, [pscustomobject]@{ name = 'same' })
    }
    if ($Uri -like '*/availabilityStatuses/current?*') {
        if ($script:azureHealthCase -eq 'failure') { throw 'Synthetic health query failure.' }
        if ($script:azureHealthCase -eq 'missing') { return [pscustomobject]@{ properties = [pscustomobject]@{} } }
        return [pscustomobject]@{ properties = [pscustomobject]@{ availabilityState = 'Available' } }
    }
    if ($script:azureMetricCase -and $Uri -like '*/metricDefinitions') {
        if ($script:azureMetricCase -eq 'enumeration') { throw 'Synthetic metric definition failure.' }
        if ($script:azureMetricCase -like 'unsupported*') {
            $exception = New-Object System.Exception 'Synthetic Azure response'
            $status = if ($script:azureMetricCase -eq 'unsupported-status') { 403 } else { 400 }
            $exception | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = $status })
            $errorRecord = New-Object System.Management.Automation.ErrorRecord $exception, 'AzureMetricError', ([System.Management.Automation.ErrorCategory]::InvalidOperation), $null
            $namespace = if ($script:azureMetricCase -eq 'unsupported-other') { 'Microsoft.Other/things' } else { 'Microsoft.Compute/virtualMachines' }
            $errorRecord.ErrorDetails = New-Object System.Management.Automation.ErrorDetails (@{ code = 'BadRequest'; message = "$namespace is not a supported platform metric namespace, supported ones are Microsoft.Test/things" } | ConvertTo-Json -Compress)
            throw $errorRecord
        }
        return [pscustomobject]@{
            name = [pscustomobject]@{ value = 'Percentage CPU'; localizedValue = 'CPU' }
            unit = 'Percent'; primaryAggregationType = 'Average'
        }
    }
    if ($script:azureMetricCase -and $Uri -like '*/metrics?*') {
        $validation = $Uri -like '*aggregation=Average,Total,Count,Maximum,Minimum*'
        if (($validation -and $script:azureMetricCase -eq 'validation') -or
            (-not $validation -and $script:azureMetricCase -eq 'probe')) { throw 'Synthetic metric query failure.' }
        return [pscustomobject]@{
            name = [pscustomobject]@{ value = 'Percentage CPU' }; unit = 'Percent'
            timeseries = @([pscustomobject]@{ data = @([pscustomobject]@{ average = 10.0 }) })
        }
    }
    if ($Uri -notmatch '/budgets\?') { throw "Unexpected Azure URL: $Uri" }
    if ($script:mode -eq 'budget-validation') {
        return [pscustomobject]@{ properties = [pscustomobject]@{ currentSpend = [pscustomobject]@{ amount = $script:azureBudgetValue } } }
    }
    if ($script:mode -eq 'budget') { return [pscustomobject]@{ name = 'existing' } }
}

$azureContext = [pscustomobject]@{
    Credential = @{ TenantId = 'tenant'; ApplicationId = 'app'; ClientSecret = 'mock' }
    DeviceIP = 'tenant'
    Options = @{ EnumMetrics = $false }
}
foreach ($mode in @('empty', 'budget')) {
    $script:mode = $mode
    $script:requests = @()
    $script:mutations = 0
    $items = @(& $script:providers.Azure $azureContext)
    Assert-CloudTest ($script:requests.Count -eq 1) 'Azure must only query existing budgets'
    Assert-CloudTest ($script:mutations -eq 0) 'Azure must not mutate budgets'
    if ($mode -eq 'empty') { Assert-CloudTest ($items.Count -eq 0) 'Empty budgets must not be created' }
    else { Assert-CloudTest ($items.Count -eq 3) 'Existing budgets must still produce billing monitors' }
}
function Get-AzureResourceGroupsREST { param($SubscriptionId) throw 'Empty subscription inventory must not fall back to resource groups.' }
$script:mode = 'empty'
$azureContext.Options.RequireCompleteInventory = $true
$items = @(& $script:providers.Azure $azureContext)
Assert-CloudTest ($items.Count -eq 0) 'Strict Azure discovery must accept an empty subscription-wide inventory.'
$azureContext.Options.Remove('RequireCompleteInventory')

$script:strictSubscriptionId = '11111111-2222-3333-4444-555555555555'
function Get-AzureSubscriptionsREST {
    [pscustomobject]@{ State = 'Enabled'; SubscriptionId = $script:strictSubscriptionId; SubscriptionName = 'subscription' }
    if ($script:azureDuplicateSubscription) {
        [pscustomobject]@{ State = 'Enabled'; SubscriptionId = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'; SubscriptionName = 'subscription' }
    }
}
function Get-AzureSubscriptionResourcesREST { param($SubscriptionId) throw 'mock subscription resource list failure' }
function Get-AzureResourceGroupsREST {
    param($SubscriptionId)
    [pscustomobject]@{ ResourceGroupName = 'rg1' }
}
function Get-AzureResourcesREST { param($SubscriptionId, $ResourceGroupName) throw 'mock resource-group list failure' }
$azureStrictContext = [pscustomobject]@{
    Credential = @{ TenantId = 'tenant'; ApplicationId = 'app'; ClientSecret = 'mock' }
    DeviceIP = $script:strictSubscriptionId
    Options = @{ RequireCompletePush = $true; EnumMetrics = $false }
}
$failed = $false
try { $null = @(& $script:providers.Azure $azureStrictContext) } catch { $failed = $_.Exception.Message -match 'Subscription-level resource inventory is incomplete' }
Assert-CloudTest $failed 'Strict Azure discovery must reject a failed subscription-wide listing instead of falling back to resource groups.'
$azureStrictContext.Options = @{ RequireCompleteInventory = $true; EnumMetrics = $false }
foreach ($target in @('tenant', 'subscription')) {
    $azureStrictContext.DeviceIP = $target
    $result = @(); $failed = $false
    try { $result = @(& $script:providers.Azure $azureStrictContext) } catch { $failed = $_.Exception.Message -match 'Subscription-level resource inventory is incomplete' }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "Scheduled Azure inventory must reject failed resource enumeration for '$target'."
}
$azureStrictContext.DeviceIP = 'missing-subscription'
$failed = $false
try { $null = @(& $script:providers.Azure $azureStrictContext) } catch { $failed = $_.Exception.Message -match 'not returned uniquely' }
Assert-CloudTest $failed 'Scheduled Azure inventory must reject a subscription filter that is not visible.'
$script:azureDuplicateSubscription = $true
$azureStrictContext.DeviceIP = 'subscription'
$failed = $false
try { $null = @(& $script:providers.Azure $azureStrictContext) } catch { $failed = $_.Exception.Message -match 'not returned uniquely' }
Assert-CloudTest $failed 'Scheduled Azure inventory must reject ambiguous subscription names.'
$script:azureDuplicateSubscription = $false

$azureStrictContext.DeviceIP = $script:strictSubscriptionId
function Get-AzureSubscriptionResourcesREST {
    param($SubscriptionId)
    $valid = [pscustomobject]@{
        ResourceId = "/subscriptions/$SubscriptionId/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm1"
        ResourceName = 'vm1'; ResourceType = 'Microsoft.Compute/virtualMachines'
    }
    if ($script:azureResourceCase -eq 'duplicate') { return @($valid, $valid) }
    if ($script:azureResourceCase -eq 'wrong-subscription') {
        $valid.ResourceId = '/subscriptions/other/resourceGroups/rg1/providers/Microsoft.Compute/virtualMachines/vm1'
    }
    if ($script:azureResourceCase -eq 'subscription-resource') {
        $valid.ResourceId = "/subscriptions/$SubscriptionId/providers/Microsoft.Test/things/thing1"
    }
    if ($script:azureResourceCase -eq 'missing-name') { $valid.ResourceName = '' }
    return @($valid)
}
foreach ($script:azureResourceCase in @('duplicate', 'wrong-subscription', 'subscription-resource', 'missing-name')) {
    $result = @(); $failed = $false
    try { $result = @(& $script:providers.Azure $azureStrictContext) }
    catch { $failed = $_.Exception.Message -match 'invalid or out-of-scope resource|duplicate resource ID' }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "Azure strict inventory must reject $script:azureResourceCase without returning a partial plan."
}
$script:azureResourceCase = 'valid'
$items = @(& $script:providers.Azure $azureStrictContext)
Assert-CloudTest ($items.Count -eq 1 -and $items[0].Attributes['SYS:AzureResourceID'] -like '*/resourceGroups/rg1/*') 'Azure strict inventory must retain valid resource-group resources.'
$azureStrictContext.Options.EnumMetrics = $true
$azureStrictContext.Options.RequireCompletePush = $true
foreach ($script:azureMetricCase in @('enumeration', 'validation', 'probe')) {
    $result = @(); $failed = $false
    try { $result = @(& $script:providers.Azure $azureStrictContext) }
    catch { $failed = $_.Exception.Message -match 'Azure: Metric (enumeration|validation|poll probe) failed' }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "Azure strict push discovery must reject metric $script:azureMetricCase failures without a partial plan."
}
foreach ($script:azureMetricCase in @('unsupported-status', 'unsupported-other')) {
    $result = @(); $failed = $false
    try { $result = @(& $script:providers.Azure $azureStrictContext) }
    catch { $failed = $_.Exception.Message -match 'Azure: Metric enumeration failed' }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "Azure strict push must reject mismatched $script:azureMetricCase errors."
}
$script:azureMetricCase = 'unsupported'
$itemsWithoutMetrics = @(& $script:providers.Azure $azureStrictContext)
Assert-CloudTest (@($itemsWithoutMetrics | Where-Object { $_.ItemType -eq 'ActiveMonitor' }).Count -eq 1 -and
    @($itemsWithoutMetrics | Where-Object { $_.ItemType -eq 'PerformanceMonitor' }).Count -eq 0) 'Azure strict push must accept the specific unsupported-metric-namespace response.'
$script:azureMetricCase = 'success'
$metricItems = @(& $script:providers.Azure $azureStrictContext)
Assert-CloudTest (@($metricItems | Where-Object { $_.ItemType -eq 'PerformanceMonitor' }).Count -eq 1) 'Azure strict push discovery must retain a successfully validated metric.'
$script:azureMetricCase = $null
$azureStrictContext.Options.EnumMetrics = $false
foreach ($script:azureHealthCase in @('failure', 'missing')) {
    $result = @(); $failed = $false
    try { $result = @(& $script:providers.Azure $azureStrictContext) }
    catch { $failed = $_.Exception.Message -match 'could not be validated|returned a missing field' }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "Azure strict push must reject $script:azureHealthCase health validation without a partial plan."
}
$script:azureHealthCase = $null
$budgetValidationItem = [pscustomobject]@{
    Name = 'budget'; ItemType = 'PerformanceMonitor'
    Attributes = @{ 'Azure Budget Name' = 'budget' }
    MonitorParams = @{
        RestApiUrl = "https://management.azure.com/subscriptions/$($script:strictSubscriptionId)/providers/Microsoft.Consumption/budgets?api-version=2024-08-01"
        RestApiJsonPath = '$.properties.currentSpend.amount'
    }
}
$script:mode = 'budget-validation'
foreach ($script:azureBudgetValue in @($null, 'not-a-number', 'NaN', 'Infinity')) {
    $failed = $false
    try { Assert-AzureWUGMonitorResponses -Plan @($budgetValidationItem) }
    catch { $failed = $_.Exception.Message -match 'null field|non-numeric budget value' }
    Assert-CloudTest $failed "Azure strict push must reject invalid budget value '$script:azureBudgetValue'."
}
$script:azureBudgetValue = 12.5
Assert-AzureWUGMonitorResponses -Plan @($budgetValidationItem)
$budgetValidationItem.MonitorParams.RestApiJsonPath = '$.properties.currentSpend.amount[0]'
$failed = $false
try { Assert-AzureWUGMonitorResponses -Plan @($budgetValidationItem) }
catch { $failed = $_.Exception.Message -match 'unsupported validation path' }
Assert-CloudTest $failed 'Azure strict push must reject unsupported budget paths.'
foreach ($script:mode in @('budget-error', 'budget-duplicate')) {
    $result = @(); $failed = $false
    try { $result = @(& $script:providers.Azure $azureStrictContext) }
    catch { $failed = $_.Exception.Message -match 'Budget enumeration' }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "Azure strict push discovery must reject $script:mode without a partial plan."
}
$script:mode = 'empty'
$azureStrictContext.Options.Remove('RequireCompletePush')
$azureItem = $items[0].PSObject.Copy()
$azureItem | Add-Member -NotePropertyName ProviderName -NotePropertyValue 'Azure' -Force
$otherAzureItem = $azureItem.PSObject.Copy()
$otherAzureItem.Attributes = $azureItem.Attributes.Clone()
$otherAzureItem.Attributes['SYS:AzureResourceID'] = $azureItem.Attributes['SYS:AzureResourceID'].Replace('/rg1/', '/rg2/')
$otherAzureItem.MonitorParams = $azureItem.MonitorParams.Clone()
$otherAzureItem.MonitorParams.RestApiUrl = $azureItem.MonitorParams.RestApiUrl.Replace('/rg1/', '/rg2/')
$azurePerfItem = $azureItem.PSObject.Copy()
$azurePerfItem.ItemType = 'PerformanceMonitor'
$azurePerfItem.UniqueKey = 'Azure:fixture:perf:cpu'
$azurePerfItem.MonitorParams = @{
    RestApiUrl = "https://management.azure.com$($azureItem.Attributes['SYS:AzureResourceID'])/providers/Microsoft.Insights/metrics?api-version=2024-02-01"
    RestApiJsonPath = '$.value[0].timeseries[0].data[0].average'
    RestApiHttpMethod = 'GET'; RestApiHttpTimeoutMs = '15000'; RestApiUseAnonymousAccess = '0'
}
$azureWugPlan = @(Get-AzureWUGDevicePlan -Plan @($azureItem, $otherAzureItem, $azurePerfItem) -SubscriptionId $script:strictSubscriptionId)
Assert-CloudTest ($azureWugPlan.Count -eq 2 -and $azureWugPlan[0].WUGName -ne $azureWugPlan[1].WUGName -and
    $azureWugPlan[0].Items.Count -eq 2 -and $azureWugPlan[0].Items[0].Name -ne $azureWugPlan[1].Items[0].Name) 'Azure WUG planning must separate same-named resources and retain all monitors.'
$budgetItem = $azurePerfItem.PSObject.Copy()
$budgetItem.Attributes = @{ 'Azure Subscription ID' = $script:strictSubscriptionId; 'Azure Budget Name' = 'monthly-budget' }
$budgetItem.MonitorParams = $azurePerfItem.MonitorParams.Clone()
$budgetItem.MonitorParams.RestApiUrl = "https://management.azure.com/subscriptions/$($script:strictSubscriptionId)/providers/Microsoft.Consumption/budgets/monthly-budget?api-version=2023-05-01"
$budgetPlan = @(Get-AzureWUGDevicePlan -Plan @($budgetItem) -SubscriptionId $script:strictSubscriptionId)
Assert-CloudTest ($budgetPlan.Count -eq 1 -and $budgetPlan[0].DeviceType -eq 'Budget') 'Azure WUG planning must give budgets their own subscription-scoped identity.'
$badAzureItem = $azureItem.PSObject.Copy()
$badAzureItem.MonitorParams = $azureItem.MonitorParams.Clone()
$badAzureItem.MonitorParams.RestApiUrl = 'https://other.invalid/credential'
$failed = $false; $result = @()
try { $result = @(Get-AzureWUGDevicePlan -Plan @($azureItem, $badAzureItem) -SubscriptionId $script:strictSubscriptionId) } catch { $failed = $_.Exception.Message -match 'invalid endpoint' }
Assert-CloudTest ($failed -and $result.Count -eq 0) 'Azure WUG planning must reject credential-bearing requests outside Azure without returning a partial plan.'
$badAzureItem.MonitorParams.RestApiUrl = $otherAzureItem.MonitorParams.RestApiUrl
$failed = $false
try { $null = @(Get-AzureWUGDevicePlan -Plan @($badAzureItem) -SubscriptionId $script:strictSubscriptionId) } catch { $failed = $_.Exception.Message -match 'invalid active-monitor definition' }
Assert-CloudTest $failed 'Azure WUG planning must reject monitors pointing at a different resource.'
$failed = $false
try { $null = @(Get-AzureWUGDevicePlan -Plan @($azureItem, $azureItem) -SubscriptionId $script:strictSubscriptionId) } catch { $failed = $_.Exception.Message -match 'duplicate monitor identity' }
Assert-CloudTest $failed 'Azure WUG planning must reject duplicate monitor identities.'
$failed = $false
try { $null = @(Get-AzureWUGDevicePlan -Plan @($azurePerfItem) -SubscriptionId $script:strictSubscriptionId) } catch { $failed = $_.Exception.Message -match 'incomplete health-monitor' }
Assert-CloudTest $failed 'Azure WUG planning must reject resources with missing health monitors.'
$failed = $false
try { $null = @(Get-AzureWUGDevicePlan -Plan @($azureItem) -SubscriptionId 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee') } catch { $failed = $_.Exception.Message -match 'out-of-scope subscription' }
Assert-CloudTest $failed 'Azure WUG planning must reject resources outside the selected subscriptions.'
& {
    . (Join-Path $root 'helpers\discovery\DiscoveryHelpers.ps1')
    $previousBaseUri = $global:WhatsUpServerBaseURI
    $global:WhatsUpServerBaseURI = 'https://wug.invalid'
    $global:AzurePreflightFixture = @{
        CredentialBags = @(
            [pscustomobject]@{ name = 'CredRestAPI:Authtype'; value = '1' }
            [pscustomobject]@{ name = 'CredRestAPI:GrantType'; value = '0' }
            [pscustomobject]@{ name = 'CredRestAPI:TokenUrl'; value = 'https://login.microsoftonline.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/oauth2/v2.0/token' }
            [pscustomobject]@{ name = 'CredRestAPI:ClientId'; value = 'bbbbbbbb-cccc-dddd-eeee-ffffffffffff' }
            [pscustomobject]@{ name = 'CredRestAPI:Scope'; value = 'https://management.azure.com/.default' }
            [pscustomobject]@{ name = 'CredRestAPI:IgnoreCertificateErrorsForOAuth2Token'; value = 'False' }
        )
        Libraries = @{ active = @{}; performance = @{} }
        Match = 'NotFound'; Assignment = $null; BadPaging = $false; DeviceCredential = '77'
    }
    function Get-WUGDiscoveryOwnedDeviceMatches {
        param($DevicePlan, $AttributeName, $MarkerPrefix)
        if ($AttributeName -ne 'DiscoveryHelper.Azure.Identity' -or $MarkerPrefix -ne 'WUGDiscovery.Azure/v1/') { throw 'Unexpected ownership lookup.' }
        foreach ($device in $DevicePlan) {
            [pscustomobject]@{ Identity = $device.Identity; Match = $global:AzurePreflightFixture.Match; DeviceId = 200 }
        }
    }
    function Get-WUGMonitorLibraryMap {
        param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames)
        if (-not $AsObject -or -not $RejectDuplicateNames) { throw 'Unsafe library lookup.' }
        return $global:AzurePreflightFixture.Libraries[$Type]
    }
    function Get-WUGAPIResponse {
        [CmdletBinding()]
        param($Uri, $Method, $MaxRetries)
        if ($Method -ne 'GET' -or $Uri -notlike 'https://wug.invalid/api/v1/*') { throw 'Unexpected network request.' }
        if ($Uri -like '*/credentials/77?view=details') {
            return [pscustomobject]@{ data = [pscustomobject]@{ id = '77'; type = 'rest api'; propertyBags = $global:AzurePreflightFixture.CredentialBags } }
        }
        if ($Uri -like '*/devices/200/credentials/-?*') {
            return [pscustomobject]@{ data = @([pscustomobject]@{ id = $global:AzurePreflightFixture.DeviceCredential }) }
        }
        if ($Uri -like '*/devices/200/monitors/-?*') {
            $rows = @()
            if ($Uri -like '*type=active*' -and $global:AzurePreflightFixture.Assignment) { $rows = @($global:AzurePreflightFixture.Assignment) }
            $size = if ($global:AzurePreflightFixture.BadPaging) { $rows.Count + 1 } else { $rows.Count }
            return [pscustomobject]@{ data = $rows; paging = [pscustomobject]@{ size = $size } }
        }
        throw "Unexpected WUG request: $Uri"
    }
    try {
        $argsForPreflight = @{
            Plan = @($azureItem); SubscriptionId = @($script:strictSubscriptionId)
            TenantId = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'
            ApplicationId = 'bbbbbbbb-cccc-dddd-eeee-ffffffffffff'
            WUGRestCredentialId = 77; ConfirmSubscriptionVisibility = $true
        }
        $result = Get-AzureWUGPreflight @argsForPreflight
        Assert-CloudTest ($result.Devices.Count -eq 1 -and $result.Matches[0].Match -eq 'NotFound') 'Azure preflight must accept a new resource with an explicitly verified OAuth credential.'
        $global:AzurePreflightFixture.CredentialBags[5].value = '0'
        $null = Get-AzureWUGPreflight @argsForPreflight
        $global:AzurePreflightFixture.CredentialBags[5].value = 'True'
        $failed = $false
        try { $null = Get-AzureWUGPreflight @argsForPreflight } catch { $failed = $_.Exception.Message -match 'OAuth TLS verification' }
        Assert-CloudTest $failed 'Azure preflight must reject an OAuth credential that disables TLS verification.'
        $global:AzurePreflightFixture.CredentialBags[5].value = 'False'
        $argsForPreflight.ConfirmSubscriptionVisibility = $false
        $failed = $false
        try { $null = Get-AzureWUGPreflight @argsForPreflight } catch { $failed = $_.Exception.Message -match 'visibility confirmation' }
        Assert-CloudTest $failed 'Azure preflight must require an explicit visibility confirmation.'
        $argsForPreflight.ConfirmSubscriptionVisibility = $true
        $global:AzurePreflightFixture.CredentialBags[2].value = 'https://untrusted.invalid/token'
        $failed = $false
        try { $null = Get-AzureWUGPreflight @argsForPreflight } catch { $failed = $_.Exception.Message -match 'TokenUrl' }
        Assert-CloudTest $failed 'Azure preflight must reject an untrusted OAuth token URL.'
        $global:AzurePreflightFixture.CredentialBags[2].value = 'https://login.microsoftonline.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/oauth2/v2.0/token'
        $global:AzurePreflightFixture.Match = 'Existing'
        $global:AzurePreflightFixture.DeviceCredential = '78'
        $failed = $false
        try { $null = Get-AzureWUGPreflight @argsForPreflight } catch { $failed = $_.Exception.Message -match 'selected REST credential' }
        Assert-CloudTest $failed 'Azure preflight must reject a different existing device credential.'
        $global:AzurePreflightFixture.DeviceCredential = '77'
        $global:AzurePreflightFixture.BadPaging = $true
        $failed = $false
        try { $null = Get-AzureWUGPreflight @argsForPreflight } catch { $failed = $_.Exception.Message -match 'incomplete active assignment page' }
        Assert-CloudTest $failed 'Azure preflight must reject incomplete assignment pages.'
        $global:AzurePreflightFixture.BadPaging = $false
        $global:AzurePreflightFixture.Assignment = [pscustomobject]@{ id = 1; monitorTypeId = 2; monitorTypeName = $result.Devices[0].Items[0].Name; type = 'active'; enabled = $true; isGlobal = $true; active = [pscustomobject]@{ comment = $result.Devices[0].OwnershipMarker } }
        $failed = $false
        try { $null = Get-AzureWUGPreflight @argsForPreflight } catch { $failed = $_.Exception.Message -match 'conflicting assignment' }
        Assert-CloudTest $failed 'Azure preflight must reject assignments without matching library definitions.'
        $plannedMonitor = $result.Devices[0].Items[0]
        $mp = $plannedMonitor.MonitorParams
        $bags = @(
            @{ name = 'MonRestApi:RestUrl'; value = [string]$mp.RestApiUrl }
            @{ name = 'MonRestApi:HttpMethod'; value = 'GET' }
            @{ name = 'MonRestApi:HttpTimeoutMs'; value = [string]$mp.RestApiTimeoutMs }
            @{ name = 'MonRestApi:IgnoreCertErrors'; value = '0' }
            @{ name = 'MonRestApi:UseAnonymousAccess'; value = '0' }
            @{ name = 'MonRestApi:CustomHeader'; value = '' }
            @{ name = 'MonRestApi:DownIfResponseCodeIsIn'; value = [string]$mp.RestApiDownIfResponseCodeIsIn }
            @{ name = 'MonRestApi:ComparisonList'; value = [string]$mp.RestApiComparisonList }
            @{ name = 'Cred:Type'; value = '8192' }
        ) | ForEach-Object { [pscustomobject]$_ }
        $global:AzurePreflightFixture.Libraries.active[$plannedMonitor.Name] = [pscustomobject]@{
            id = 2; name = $plannedMonitor.Name; propertyBags = @($bags)
            monitorTypeInfo = [pscustomobject]@{ baseType = 'active'; classId = 'f0610672-d515-4268-bd21-ac5ebb1476ff' }
        }
        $null = Get-AzureWUGPreflight @argsForPreflight
        $bags[0].value = 'https://untrusted.invalid/'
        $failed = $false
        try { $null = Get-AzureWUGPreflight @argsForPreflight } catch { $failed = $_.Exception.Message -match 'MonRestApi:RestUrl' }
        Assert-CloudTest $failed 'Azure preflight must reject conflicting monitor library definitions.'
        $bags[0].value = [string]$mp.RestApiUrl
        $global:AzurePreflightFixture.Assignment.enabled = $false
        $failed = $false
        try { $null = Get-AzureWUGPreflight @argsForPreflight } catch { $failed = $_.Exception.Message -match 'conflicting assignment' }
        Assert-CloudTest $failed 'Azure preflight must reject disabled existing assignments.'
    }
    finally {
        $global:WhatsUpServerBaseURI = $previousBaseUri
        Remove-Variable -Name AzurePreflightFixture -Scope Global
    }
}
& {
    . (Join-Path $root 'helpers\discovery\DiscoveryHelpers.ps1')
    $previousBaseUri = $global:WhatsUpServerBaseURI
    $global:WhatsUpServerBaseURI = 'https://wug.invalid'
    $global:AzureProvisionFixture = @{
        Device = $null; Credential = $null; Libraries = @{ active = @{}; performance = @{} }
        Assignments = [System.Collections.Generic.List[object]]::new()
        Writes = 0; DropAssignment = $false
    }
    function Get-WUGDiscoveryOwnedDeviceMatches {
        param($DevicePlan, $AttributeName, $MarkerPrefix)
        foreach ($device in $DevicePlan) {
            $existing = $global:AzureProvisionFixture.Device
            if ($existing -and ($existing.name -cne $device.WUGName -or $existing.marker -cne $device.OwnershipMarker)) { throw 'Device ownership conflict.' }
            [pscustomobject]@{ Identity = $device.Identity; Match = if ($existing) { 'Existing' } else { 'NotFound' }; DeviceId = if ($existing) { 200 } else { $null } }
        }
    }
    function Get-WUGMonitorLibraryMap {
        param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames)
        return $global:AzureProvisionFixture.Libraries[$Type]
    }
    function Add-WUGActiveMonitor {
        [CmdletBinding(SupportsShouldProcess = $true)]
        param($Type, $Name, $RestApiUrl, $RestApiMethod, $RestApiTimeoutMs, $RestApiUseAnonymous,
            $RestApiComparisonList, $RestApiDownIfResponseCodeIsIn)
        $bags = @(
            @{ name = 'MonRestApi:RestUrl'; value = [string]$RestApiUrl }
            @{ name = 'MonRestApi:HttpMethod'; value = [string]$RestApiMethod }
            @{ name = 'MonRestApi:HttpTimeoutMs'; value = [string]$RestApiTimeoutMs }
            @{ name = 'MonRestApi:IgnoreCertErrors'; value = '0' }
            @{ name = 'MonRestApi:UseAnonymousAccess'; value = [string]$RestApiUseAnonymous }
            @{ name = 'MonRestApi:CustomHeader'; value = '' }
            @{ name = 'MonRestApi:DownIfResponseCodeIsIn'; value = [string]$RestApiDownIfResponseCodeIsIn }
            @{ name = 'MonRestApi:ComparisonList'; value = [string]$RestApiComparisonList }
            @{ name = 'Cred:Type'; value = '8192' }
        ) | ForEach-Object { [pscustomobject]$_ }
        $global:AzureProvisionFixture.Libraries.active[$Name] = [pscustomobject]@{
            id = 100; name = $Name; propertyBags = @($bags)
            monitorTypeInfo = [pscustomobject]@{ baseType = 'active'; classId = 'f0610672-d515-4268-bd21-ac5ebb1476ff' }
        }
        $global:AzureProvisionFixture.Writes++
        return 100
    }
    function Add-WUGPerformanceMonitor {
        [CmdletBinding(SupportsShouldProcess = $true)]
        param($Type, $Name, $RestApiUrl, $RestApiJsonPath, $RestApiHttpMethod, $RestApiHttpTimeoutMs, $RestApiUseAnonymousAccess)
        $bags = @(
            @{ name = 'RdcRestApi:RestUrl'; value = [string]$RestApiUrl }
            @{ name = 'RdcRestApi:JsonPath'; value = [string]$RestApiJsonPath }
            @{ name = 'RdcRestApi:HttpMethod'; value = [string]$RestApiHttpMethod }
            @{ name = 'RdcRestApi:HttpTimeoutMs'; value = [string]$RestApiHttpTimeoutMs }
            @{ name = 'RdcRestApi:IgnoreCertErrors'; value = '0' }
            @{ name = 'RdcRestApi:UseAnonymousAccess'; value = [string]$RestApiUseAnonymousAccess }
            @{ name = 'RdcRestApi:CustomHeader'; value = '' }
        ) | ForEach-Object { [pscustomobject]$_ }
        $global:AzureProvisionFixture.Libraries.performance[$Name] = [pscustomobject]@{
            id = 101; name = $Name; propertyBags = @($bags)
            monitorTypeInfo = [pscustomobject]@{ baseType = 'performance'; classId = '987bb6a4-70f4-4f46-97c6-1c9dd1766437' }
        }
        $global:AzureProvisionFixture.Writes++
        return [pscustomobject]@{ Success = $true; MonitorId = 101 }
    }
    function Add-WUGDeviceTemplate {
        [CmdletBinding(SupportsShouldProcess = $true)]
        param($displayName, $DeviceAddress, $Hostname, $Attributes, [switch]$NoDefaultActiveMonitor)
        $marker = @($Attributes | Where-Object { $_.name -eq 'DiscoveryHelper.Azure.Identity' })[0].value
        $global:AzureProvisionFixture.Device = [pscustomobject]@{ name = $displayName; marker = $marker }
        $global:AzureProvisionFixture.Writes++
        return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 200 }) }
    }
    function Get-WUGAPIResponse {
        [CmdletBinding()]
        param($Uri, $Method, $Body, $MaxRetries)
        if ($Uri -notlike 'https://wug.invalid/api/v1/*') { throw 'Unexpected network request.' }
        if ($Uri -like '*/credentials/77?view=details' -and $Method -eq 'GET') {
            return [pscustomobject]@{ data = [pscustomobject]@{ id = '77'; type = 'rest api'; propertyBags = @(
                [pscustomobject]@{ name = 'CredRestAPI:Authtype'; value = '1' }
                [pscustomobject]@{ name = 'CredRestAPI:GrantType'; value = '0' }
                [pscustomobject]@{ name = 'CredRestAPI:TokenUrl'; value = 'https://login.microsoftonline.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/oauth2/v2.0/token' }
                [pscustomobject]@{ name = 'CredRestAPI:ClientId'; value = 'bbbbbbbb-cccc-dddd-eeee-ffffffffffff' }
                [pscustomobject]@{ name = 'CredRestAPI:Scope'; value = 'https://management.azure.com/.default' }
                [pscustomobject]@{ name = 'CredRestAPI:IgnoreCertificateErrorsForOAuth2Token'; value = '0' }
            ) } }
        }
        if ($Uri -like '*/devices/200/credentials/-*') {
            if ($Method -eq 'PUT') {
                $global:AzureProvisionFixture.Credential = [string](ConvertFrom-Json -InputObject $Body)
                $global:AzureProvisionFixture.Writes++
                return [pscustomobject]@{ data = [pscustomobject]@{ successful = 1 } }
            }
            return [pscustomobject]@{ data = @([pscustomobject]@{ id = $global:AzureProvisionFixture.Credential }) }
        }
        if ($Uri -like '*/devices/200/monitors/-*') {
            if ($Method -eq 'POST') {
                $request = ConvertFrom-Json -InputObject $Body
                $library = $global:AzureProvisionFixture.Libraries[$request.type]
                $monitor = @($library.Values | Where-Object { [string]$_.id -eq [string]$request.monitorTypeId })[0]
                if (-not $global:AzureProvisionFixture.DropAssignment) {
                    $global:AzureProvisionFixture.Assignments.Add([pscustomobject]@{
                        id = 300 + $global:AzureProvisionFixture.Assignments.Count; monitorTypeId = $monitor.id
                        monitorTypeName = $monitor.name; enabled = $true; isGlobal = $true; active = $request.active; type = $request.type
                    })
                }
                $global:AzureProvisionFixture.Writes++
                return [pscustomobject]@{ data = [pscustomobject]@{ successful = 1 } }
            }
            $type = if ($Uri -like '*type=performance*') { 'performance' } else { 'active' }
            $rows = @($global:AzureProvisionFixture.Assignments | Where-Object { $_.type -eq $type })
            return [pscustomobject]@{ data = $rows; paging = [pscustomobject]@{ size = $rows.Count } }
        }
        throw "Unexpected WUG request: $Method $Uri"
    }
    try {
        $argsForProvision = @{
            Plan = @($azureItem, $azurePerfItem); SubscriptionId = @($script:strictSubscriptionId)
            TenantId = 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee'; ApplicationId = 'bbbbbbbb-cccc-dddd-eeee-ffffffffffff'
            WUGRestCredentialId = 77; ConfirmSubscriptionVisibility = $true; Confirm = $false
        }
        $preview = Invoke-AzureWUGProvision @argsForProvision -WhatIf
        Assert-CloudTest ($preview.Planned -and $global:AzureProvisionFixture.Writes -eq 0) 'Azure WhatIf must not write to WUG.'
        $result = Invoke-AzureWUGProvision @argsForProvision
        Assert-CloudTest ($result.DevicesCreated -eq 1 -and $result.MonitorsCreated -eq 2 -and $result.AssignmentsCreated -eq 2) 'Azure provisioning must create and verify active and performance monitors.'
        $writes = $global:AzureProvisionFixture.Writes
        $result = Invoke-AzureWUGProvision @argsForProvision
        Assert-CloudTest ($global:AzureProvisionFixture.Writes -eq $writes -and $result.DevicesCreated -eq 0 -and $result.AssignmentsCreated -eq 0) 'Azure provisioning must be idempotent.'
        $global:AzureProvisionFixture.Assignments[0].enabled = $false
        $failed = $false
        try { $null = Invoke-AzureWUGProvision @argsForProvision } catch { $failed = $_.Exception.Message -match 'conflicting assignment' }
        Assert-CloudTest ($failed -and $global:AzureProvisionFixture.Writes -eq $writes) 'Azure provisioning must reject existing conflicts before writes.'
        $global:AzureProvisionFixture.Assignments[0].enabled = $true
        $global:AzureProvisionFixture.Assignments.RemoveAt(1)
        $global:AzureProvisionFixture.DropAssignment = $true
        $failed = $false
        try { $null = Invoke-AzureWUGProvision @argsForProvision } catch { $failed = $_.Exception.Message -match 'did not persist assignment' -and $_.Exception.Message -match 'partially changed' }
        Assert-CloudTest $failed 'Azure provisioning must report partial changes when assignment readback fails.'
    }
    finally {
        $global:WhatsUpServerBaseURI = $previousBaseUri
        Remove-Variable -Name AzureProvisionFixture -Scope Global
    }
}

$ociContext = [pscustomobject]@{
    Credential = @{}
    DeviceIP = 'ocid1.tenancy.oc1..mock'
    Options = @{ RequireCompletePush = $true }
}
$failed = $false
try { $null = @(& $script:providers.OCI $ociContext) } catch { $failed = $_.Exception.Message -match 'regional and permission coverage is not proven' }
Assert-CloudTest $failed 'Strict OCI discovery must reject unproven regional and permission coverage'

$script:ociMode = 'normal'
$script:ociPages = @()
function Get-OCIIdentityRegionSubscriptionsList {
    [CmdletBinding()]
    param($TenancyId, $ConfigFile, $Profile, [switch]$FullResponse)
    if ($TenancyId -ne 'tenancy' -or $ConfigFile -ne 'config' -or $Profile -ne 'profile' -or -not $FullResponse) {
        throw 'OCI region lookup lost its connection settings.'
    }
    if ($script:ociRegionMode -eq 'invalid') { return [pscustomobject]@{} }
    if ($script:ociRegionMode -eq 'empty') { return [pscustomobject]@{ Items=@() } }
    if ($script:ociRegionMode -eq 'pending') { return [pscustomobject]@{ Items=@([pscustomobject]@{ RegionName='us-east-1'; Status='IN_PROGRESS' }) } }
    if ($script:ociRegionMode -eq 'duplicate') {
        return [pscustomobject]@{ Items=@([pscustomobject]@{ RegionName='us-east-1'; Status='READY' }, [pscustomobject]@{ RegionName='us-east-1'; Status='READY' }) }
    }
    return [pscustomobject]@{ Items=@([pscustomobject]@{ RegionName='us-east-1'; Status='READY' }, [pscustomobject]@{ RegionName='us-west-1'; Status='READY' }) }
}
$regions = @(Get-OCISubscribedRegions -TenancyId 'tenancy' -ConfigFile 'config' -Profile 'profile')
Assert-CloudTest (($regions -join ',') -eq 'us-east-1,us-west-1') 'OCI must enumerate all ready subscribed regions.'
foreach ($script:ociRegionMode in @('invalid', 'empty', 'pending', 'duplicate')) {
    $result = @(); $failed = $false
    try { $result = @(Get-OCISubscribedRegions -TenancyId 'tenancy' -ConfigFile 'config' -Profile 'profile') } catch { $failed = $true }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "OCI must reject invalid region subscription results: $script:ociRegionMode"
}
$script:ociRegionMode = $null
function Get-OCIIdentityCompartmentsList {
    [CmdletBinding()]
    param($CompartmentId, $CompartmentIdInSubtree, $AccessLevel, $Page, $ConfigFile, $Profile, $Region, [switch]$FullResponse)
    if ($CompartmentId -ne 'tenancy' -or -not $CompartmentIdInSubtree -or $AccessLevel -ne 'ANY' -or
        $ConfigFile -ne 'config' -or $Profile -ne 'profile' -or $Region -ne 'region' -or -not $FullResponse) {
        throw 'OCI compartment request did not retain hierarchy or connection parameters.'
    }
    $script:ociPages += [string]$Page
    if ($script:ociMode -eq 'invalid') { return [pscustomobject]@{ OpcNextPage = $null } }
    if ($script:ociMode -eq 'null-items' -and $Page) { return [pscustomobject]@{ Items = $null; OpcNextPage = $null } }
    if ($script:ociMode -eq 'null-item' -and $Page) { return [pscustomobject]@{ Items = @($null); OpcNextPage = $null } }
    if ($script:ociMode -eq 'error' -and $Page) { throw 'Synthetic compartment page failure.' }
    if ($script:ociMode -eq 'repeat') { return [pscustomobject]@{ Items = @(); OpcNextPage = 'same' } }
    if (-not $Page) {
        return [pscustomobject]@{ Items = @([pscustomobject]@{ Id='parent'; Name='parent'; LifecycleState='ACTIVE' }); OpcNextPage='token' }
    }
    if ($Page -ceq 'token') {
        return [pscustomobject]@{ Items = @([pscustomobject]@{ Id='nested'; Name='nested'; LifecycleState='ACTIVE' }); OpcNextPage='TOKEN' }
    }
    return [pscustomobject]@{ Items = @([pscustomobject]@{ Id='deleted'; Name='deleted'; LifecycleState='DELETED' }); OpcNextPage=$null }
}
$ociArgs = @{ TenancyId='tenancy'; ConfigFile='config'; Profile='profile'; Region='region' }
$compartments = @(Get-OCICompartments @ociArgs)
Assert-CloudTest (($compartments.CompartmentId -join ',') -ceq 'parent,nested') 'OCI must include active nested compartments across all pages.'
Assert-CloudTest (($script:ociPages -join ',') -ceq ',token,TOKEN') 'OCI pagination tokens must be followed case-sensitively.'
foreach ($mode in @('repeat', 'invalid', 'null-items', 'null-item', 'error')) {
    $script:ociMode = $mode
    $result = @(); $failed = $false
    try { $result = @(Get-OCICompartments @ociArgs) } catch { $failed = $true }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "OCI must reject incomplete compartment inventory: $mode"
}
function Get-OCIComputeInstancesList {
    [CmdletBinding()]
    param($CompartmentId, $Region, $ConfigFile, $Profile, [switch]$FullResponse)
    $items = @([pscustomobject]@{ Id='instance'; DisplayName='vm'; CompartmentId=$CompartmentId })
    if ($script:vnicSecondInstance) { $items += [pscustomobject]@{ Id='second'; DisplayName='vm2'; CompartmentId=$CompartmentId } }
    [pscustomobject]@{ Items=$items; OpcNextPage=$null }
}
function Get-OCIComputeVnicAttachmentsList {
    [CmdletBinding()]
    param($CompartmentId, $InstanceId, $Region, $ConfigFile, $Profile, $Page, [switch]$FullResponse)
    if ($InstanceId -eq 'second') { throw 'Synthetic second instance VNIC failure.' }
    if (-not $Page) { return [pscustomobject]@{ Items=@([pscustomobject]@{ LifecycleState='ATTACHED'; VnicId='secondary' }); OpcNextPage='next' } }
    if ($script:vnicFailure) { throw 'Synthetic attachment page failure.' }
    if ($script:vnicNoPrimary) { return [pscustomobject]@{ Items=@(); OpcNextPage=$null } }
    if ($script:vnicNullPage) { return [pscustomobject]@{ Items=$null; OpcNextPage=$null } }
    [pscustomobject]@{ Items=@([pscustomobject]@{ LifecycleState='ATTACHED'; VnicId='primary' }); OpcNextPage=$null }
}
function Get-OCIVirtualNetworkVnic {
    [CmdletBinding()]
    param($VnicId, $Region, $ConfigFile, $Profile)
    if ($script:vnicInvalidDetail) { return [pscustomobject]@{ IsPrimary='false' } }
    if ($VnicId -eq 'secondary') { return [pscustomobject]@{ IsPrimary=$false; PublicIp='192.0.2.1'; PrivateIp='10.0.0.1' } }
    return [pscustomobject]@{ IsPrimary=$true; PrivateIp='10.0.0.2'; DisplayName='primary' }
}
$instances = @(Get-OCIComputeInstances -CompartmentId 'parent' -Region 'region' -ConfigFile 'config' -Profile 'profile')
Assert-CloudTest ($instances.Count -eq 1 -and $instances[0].VnicName -eq 'primary' -and
    $instances[0].PrivateIP -eq '10.0.0.2' -and $instances[0].PublicIP -eq 'N/A') 'OCI must find a primary VNIC on later pages without retaining a secondary IP.'
$script:vnicFailure = $true
$warnings = @()
$instances = @(Get-OCIComputeInstances -CompartmentId 'parent' -Region 'region' -ConfigFile 'config' -Profile 'profile' -WarningVariable warnings -WarningAction SilentlyContinue)
Assert-CloudTest ($warnings.Count -eq 1 -and $instances[0].PrivateIP -eq 'N/A' -and $instances[0].PublicIP -eq 'N/A') 'OCI must warn and discard partial VNIC addresses when a later page fails.'
foreach ($vnicCase in @('failure', 'null-page', 'no-primary', 'invalid-detail')) {
    $script:vnicFailure = $vnicCase -eq 'failure'
    $script:vnicNullPage = $vnicCase -eq 'null-page'
    $script:vnicNoPrimary = $vnicCase -eq 'no-primary'
    $script:vnicInvalidDetail = $vnicCase -eq 'invalid-detail'
    $result = @(); $failed = $false
    try { $result = @(Get-OCIComputeInstances -CompartmentId 'parent' -Region 'region' -ConfigFile 'config' -Profile 'profile' -RequireCompleteInventory) }
    catch { $failed = $_.Exception.Message -match 'Could not resolve VNIC' }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "OCI strict inventory must reject incomplete VNIC resolution: $vnicCase"
}
$script:vnicFailure = $false
$script:vnicNullPage = $false
$script:vnicInvalidDetail = $false
$script:vnicNoPrimary = $false
$script:vnicSecondInstance = $true
$result = @(); $failed = $false
try { $result = @(Get-OCIComputeInstances -CompartmentId 'parent' -RequireCompleteInventory) }
catch { $failed = $_.Exception.Message -match 'Could not resolve VNIC' }
Assert-CloudTest ($failed -and $result.Count -eq 0) 'OCI strict inventory must not return earlier instances when a later VNIC lookup fails.'
$script:vnicSecondInstance = $false
$script:vnicNoPrimary = $true
$instances = @(Get-OCIComputeInstances -CompartmentId 'parent' -Region 'region' -ConfigFile 'config' -Profile 'profile')
Assert-CloudTest ($instances[0].PrivateIP -eq 'N/A' -and $instances[0].PublicIP -eq 'N/A') 'OCI must not report a secondary VNIC as the primary.'
$script:vnicNoPrimary = $false

$script:ociListMode = 'normal'
function Get-OCIFixtureListPage {
    param($Page)
    if ($script:ociListMode -eq 'invalid') { return [pscustomobject]@{ OpcNextPage=$null } }
    if ($script:ociListMode -eq 'error' -and $Page) { throw 'Synthetic resource page failure.' }
    if ($script:ociListMode -eq 'repeat') { return [pscustomobject]@{ Items=@(); OpcNextPage='same' } }
    if (-not $Page) { return [pscustomobject]@{ Items=@(); OpcNextPage='next' } }
    return [pscustomobject]@{ Items=@(); OpcNextPage=$null }
}
function Get-OCIComputeInstancesList { [CmdletBinding()] param($CompartmentId, $Page, [switch]$FullResponse) Get-OCIFixtureListPage -Page $Page }
function Get-OCIDatabaseDbSystemsList { [CmdletBinding()] param($CompartmentId, $Page, [switch]$FullResponse) Get-OCIFixtureListPage -Page $Page }
function Get-OCIDatabaseAutonomousDatabasesList { [CmdletBinding()] param($CompartmentId, $Page, [switch]$FullResponse) Get-OCIFixtureListPage -Page $Page }
function Get-OCILoadbalancerLoadBalancersList { [CmdletBinding()] param($CompartmentId, $Page, [switch]$FullResponse) Get-OCIFixtureListPage -Page $Page }
foreach ($getter in @('Get-OCIComputeInstances', 'Get-OCIDBSystems', 'Get-OCIAutonomousDatabases', 'Get-OCILoadBalancers')) {
    $script:ociListMode = 'normal'
    $null = @(& $getter -CompartmentId 'parent')
    foreach ($script:ociListMode in @('repeat', 'invalid', 'error')) {
        $result = @(); $failed = $false
        try { $result = @(& $getter -CompartmentId 'parent') } catch { $failed = $true }
        Assert-CloudTest ($failed -and $result.Count -eq 0) "$getter must reject incomplete resource inventory: $script:ociListMode"
    }
}

$script:ociMode = 'normal'
$script:ociScanned = @()
function Get-OCIComputeInstances {
    param($CompartmentId, $ConfigFile, $Profile, $Region, [switch]$RequireCompleteInventory)
    if ($script:ociInventoryFailure -eq 'compute') { throw 'fixture compute failure' }
    if ($Region -ne 'region') { throw 'OCI dashboard lost the selected region.' }
    if ($script:expectStrictVnic -and -not $RequireCompleteInventory) { throw 'OCI provider omitted strict VNIC resolution.' }
    $script:ociScanned += $CompartmentId
}
$null = @(Get-OCIDashboard @ociArgs -IncludeDBSystems $false -IncludeAutonomousDBs $false -IncludeLoadBalancers $false)
Assert-CloudTest (($script:ociScanned -join ',') -ceq 'tenancy,parent,nested') 'OCI dashboard must scan the root and nested compartments with a region override.'
function Connect-OCIProfile { param($ConfigFile, $Profile) }
function Get-OCIDBSystems { param($CompartmentId, $ConfigFile, $Profile, $Region) if ($script:ociInventoryFailure -eq 'db') { throw 'fixture db failure' } }
function Get-OCIAutonomousDatabases { param($CompartmentId, $ConfigFile, $Profile, $Region) if ($script:ociInventoryFailure -eq 'autonomous') { throw 'fixture autonomous failure' } }
function Get-OCILoadBalancers { param($CompartmentId, $ConfigFile, $Profile, $Region) if ($script:ociInventoryFailure -eq 'loadbalancer') { throw 'fixture loadbalancer failure' } }
$script:ociScanned = @()
$ociContext = [pscustomobject]@{
    Credential = @{ TenancyId='tenancy'; ConfigFile='config'; Profile='profile'; Region='region' }
    DeviceIP = 'tenancy'; Options = @{}
}
$null = @(& $script:providers.OCI $ociContext)
Assert-CloudTest (($script:ociScanned -join ',') -ceq 'tenancy,parent,nested') 'OCI provider must discover nested compartments in the selected region.'
$ociContext.Options.RequireCompleteInventory = $true
$script:expectStrictVnic = $true
$null = @(& $script:providers.OCI $ociContext)
foreach ($script:ociInventoryFailure in @('compute', 'db', 'autonomous', 'loadbalancer')) {
    $result = @(); $failed = $false
    try { $result = @(& $script:providers.OCI $ociContext) } catch { $failed = $true }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "OCI strict inventory must reject $script:ociInventoryFailure failures."
}
$script:ociInventoryFailure = $null

& {
    . (Join-Path $root 'helpers\azure\AzureHelpers.ps1')
    $previousToken = $script:_AzureRESTToken
    $previousExpiry = $script:_AzureRESTTokenExpiry
    $script:_AzureRESTToken = 'fixture-token'
    $script:_AzureRESTTokenExpiry = (Get-Date).AddMinutes(5)
    function Invoke-RestMethod {
        param($Uri, $Method, $Headers, $ErrorAction)
        if ($Uri -notlike 'https://management.azure.com/*') { throw 'Credential sent outside the fixture endpoint.' }
        $script:azurePaginationRequests++
        if ($script:azurePaginationMode -eq 'object') { return [pscustomobject]@{ id = 'resource'; value = 5 } }
        if ($Uri -like '*page=2*') {
            if ($script:azurePaginationMode -eq 'failure') { throw 'Synthetic second-page failure.' }
            if ($script:azurePaginationMode -eq 'repeat') {
                return [pscustomobject]@{ value = @(); nextLink = 'https://management.azure.com/items?page=2' }
            }
            return [pscustomobject]@{ value = @([pscustomobject]@{ id = 'second' }); nextLink = $null }
        }
        $next = if ($script:azurePaginationMode -eq 'foreign') { 'https://other.invalid/items?page=2' }
            else { 'https://management.azure.com/items?page=2' }
        $rows = @()
        if ($script:azurePaginationMode -ne 'success') { $rows = @([pscustomobject]@{ id = 'first' }) }
        return [pscustomobject]@{ value = $rows; nextLink = $next }
    }
    try {
        $script:azurePaginationMode = 'success'; $script:azurePaginationRequests = 0
        $result = @(Invoke-AzureREST -Uri 'https://management.azure.com/items')
        Assert-CloudTest ($result.Count -eq 1 -and $result[0].id -eq 'second' -and $script:azurePaginationRequests -eq 2) 'Azure pagination must follow a continuation link on an empty page.'
        foreach ($script:azurePaginationMode in @('failure', 'repeat', 'foreign')) {
            $script:azurePaginationRequests = 0
            $result = @(); $failed = $false
            try { $result = @(Invoke-AzureREST -Uri 'https://management.azure.com/items') } catch { $failed = $true }
            Assert-CloudTest ($failed -and $result.Count -eq 0) "Azure pagination must reject $script:azurePaginationMode without returning partial results."
            if ($script:azurePaginationMode -eq 'foreign') {
                Assert-CloudTest ($script:azurePaginationRequests -eq 1) 'Azure pagination must not send credentials to a foreign continuation host.'
            }
        }
        $script:azurePaginationMode = 'object'
        $result = Invoke-AzureREST -Uri 'https://management.azure.com/items'
        Assert-CloudTest ($result -eq 5) 'Azure REST must preserve scalar value response behavior.'
    }
    finally {
        $script:_AzureRESTToken = $previousToken
        $script:_AzureRESTTokenExpiry = $previousExpiry
        Remove-Variable azurePaginationMode, azurePaginationRequests -Scope Script -ErrorAction SilentlyContinue
    }
}

$failed = $false
try { & (Join-Path $root 'helpers\discovery\Setup-OCI-Discovery.ps1') -RequireCompletePush -NonInteractive }
catch { $failed = $_.Exception.Message -match 'complete runner push is not supported' -and $_.Exception.Message -match 'regional and permission coverage is not proven' }
Assert-CloudTest $failed 'OCI strict push must remain blocked for its inventory-completeness risk.'
$failed = $false
try { & (Join-Path $root 'helpers\discovery\Setup-Azure-Discovery.ps1') -RequireCompletePush -NonInteractive }
catch { $failed = $_.Exception.Message -match 'visibility confirmation' }
Assert-CloudTest $failed 'Azure strict push must require an explicit scope, credential and visibility confirmation.'
foreach ($action in @('PushToWUG', 'DashboardAndPush')) {
    $failed = $false
    try { & (Join-Path $root 'helpers\discovery\Setup-Azure-Discovery.ps1') -Action $action -NonInteractive } catch { $failed = $_.Exception.Message -match 'Azure WUG push is disabled' }
    Assert-CloudTest $failed "Azure $action must be blocked before authentication or WUG changes."
}
$azureSetup = Get-Content (Join-Path $root 'helpers\discovery\Setup-Azure-Discovery.ps1') -Raw
$azureGuardEnd = $azureSetup.IndexOf('# --- Output directory')
Assert-CloudTest ($azureGuardEnd -gt 0) 'Azure setup guards must precede output creation and authentication.'
$azureSetupGuard = [scriptblock]::Create($azureSetup.Substring(0, $azureGuardEnd))
$strictAzureSetupArgs = @{
    TenantId = '11111111-1111-1111-1111-111111111111'
    SubscriptionFilter = '22222222-2222-2222-2222-222222222222,33333333-3333-3333-3333-333333333333'
    WUGRestCredentialId = 166; ConfirmSubscriptionVisibility = $true
    RequireCompletePush = $true; NonInteractive = $true
}
foreach ($action in @('PushToWUG', 'DashboardAndPush')) {
    & $azureSetupGuard @strictAzureSetupArgs -Action $action
}
foreach ($case in @('duplicate-subscription', 'tenant-scope', 'missing-visibility', 'explicit-wug-credential')) {
    $argsForGuard = $strictAzureSetupArgs.Clone()
    $argsForGuard.Action = 'PushToWUG'
    switch ($case) {
        'duplicate-subscription' { $argsForGuard.SubscriptionFilter = '22222222-2222-2222-2222-222222222222,22222222-2222-2222-2222-222222222222' }
        'tenant-scope' { $argsForGuard.SubscriptionFilter = 'all' }
        'missing-visibility' { $argsForGuard.ConfirmSubscriptionVisibility = $false }
        'explicit-wug-credential' { $argsForGuard.WUGCredential = New-Object PSCredential 'fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force) }
    }
    $failed = $false
    try { & $azureSetupGuard @argsForGuard } catch { $failed = $_.Exception.Message -match 'Azure strict push requires' }
    Assert-CloudTest $failed "Azure strict setup must reject $case before authentication or WUG changes."
}
$mockStart = $azureSetup.IndexOf('# --- Load helpers')
$mockEnd = $azureSetup.IndexOf('# STEP 1: Gather target info', $mockStart)
Assert-CloudTest ($mockStart -ge 0 -and $mockEnd -gt $mockStart) 'Azure setup fixture cannot locate dependency loading.'
$azureSetupMocks = @'
function Resolve-DiscoveryCredential {
    param($Name, $CredType, $ProviderLabel, [switch]$NonInteractive, [switch]$AutoUse)
    if ($CredType -eq 'AzureSP') {
        $tenant = if ($global:AzureSetupFixture.Mode -eq 'wrong-tenant') { 'aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa' } else { '11111111-1111-1111-1111-111111111111' }
        return [PSCredential]::new("$tenant|44444444-4444-4444-4444-444444444444", (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
    }
    if ($Name -ne 'WUG.Server' -or $CredType -ne 'WUGServer' -or -not $NonInteractive) { throw 'Incorrect WUG vault lookup.' }
    return @{ Server = 'fixture'; Port = 9644; Protocol = 'https'; Credential = [PSCredential]::new('fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force)); IgnoreSSL = $true }
}
function Get-DiscoveryProvider {
    param($Name)
    if ($Name -ne 'Azure') { throw 'Incorrect Azure provider.' }
    return [pscustomobject]@{ DiscoverScript = {
        param($ctx)
        if (-not $ctx.Options.RequireCompletePush -or
            $ctx.DeviceIP -ne '22222222-2222-2222-2222-222222222222,33333333-3333-3333-3333-333333333333' -or
            $ctx.Credential.ApplicationId -ne '44444444-4444-4444-4444-444444444444') { throw 'Incorrect strict discovery context.' }
        $global:AzureSetupFixture.Calls.Add('discovery')
        if ($global:AzureSetupFixture.Mode -eq 'discovery-failure') { throw 'fixture discovery failure' }
        return [pscustomobject]@{ Name = 'fixture'; Attributes = @{}; MonitorParams = @{} }
    } }
}
function Get-AzureWUGDevicePlan {
    param($Plan, $SubscriptionId)
    if (@($Plan).Count -ne 1 -or $Plan[0].ProviderName -ne 'Azure' -or
        ($SubscriptionId -join ',') -ne '22222222-2222-2222-2222-222222222222,33333333-3333-3333-3333-333333333333') { throw 'Incorrect WUG plan scope.' }
    $global:AzureSetupFixture.Calls.Add('plan')
    return [pscustomobject]@{ Identity = 'fixture' }
}
function Connect-WUGServer {
    [CmdletBinding()]
    param($serverUri, $Port, $Protocol, $Credential, [switch]$IgnoreSSLErrors, [switch]$DoNotSave)
    if ($serverUri -ne 'fixture' -or $Port -ne 9644 -or $Protocol -ne 'https' -or -not $Credential -or -not $IgnoreSSLErrors -or -not $DoNotSave) { throw 'Incorrect WUG connection.' }
    $global:AzureSetupFixture.Calls.Add('connect')
}
function Invoke-AzureWUGProvision {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($Plan, $SubscriptionId, $TenantId, $ApplicationId, $WUGRestCredentialId, [switch]$ConfirmSubscriptionVisibility)
    if (@($Plan).Count -ne 1 -or ($SubscriptionId -join ',') -ne '22222222-2222-2222-2222-222222222222,33333333-3333-3333-3333-333333333333' -or
        $TenantId -ne '11111111-1111-1111-1111-111111111111' -or $ApplicationId -ne '44444444-4444-4444-4444-444444444444' -or
        $WUGRestCredentialId -ne 166 -or -not $ConfirmSubscriptionVisibility) { throw 'Incorrect Azure provisioning arguments.' }
    $global:AzureSetupFixture.Calls.Add('provision')
}
'@
$azureSetupScriptBlock = [scriptblock]::Create($azureSetup.Substring(0, $mockStart) + $azureSetupMocks + "`r`n" + $azureSetup.Substring($mockEnd))
try {
    $global:AzureSetupFixture = @{ Mode = 'success'; Calls = [System.Collections.Generic.List[string]]::new() }
    & $azureSetupScriptBlock @strictAzureSetupArgs -Action PushToWUG -OutputPath $root
    Assert-CloudTest (($global:AzureSetupFixture.Calls -join ',') -eq 'discovery,plan,connect,provision') 'Azure strict setup must discover, validate, connect, then provision with its selected scope.'
    foreach ($case in @('wrong-tenant', 'discovery-failure')) {
        $global:AzureSetupFixture = @{ Mode = $case; Calls = [System.Collections.Generic.List[string]]::new() }
        $failed = $false
        try { & $azureSetupScriptBlock @strictAzureSetupArgs -Action PushToWUG -OutputPath $root } catch { $failed = $true }
        Assert-CloudTest ($failed -and -not $global:AzureSetupFixture.Calls.Contains('connect') -and
            -not $global:AzureSetupFixture.Calls.Contains('provision')) "Azure strict setup must stop before WUG on $case."
    }
}
finally { Remove-Variable AzureSetupFixture -Scope Global -ErrorAction SilentlyContinue }
$awsSetup = Get-Content (Join-Path $root 'helpers\discovery\Setup-AWS-Discovery.ps1') -Raw
Assert-CloudTest ($awsSetup.Contains('-Options $discoveryOptions') -and -not $awsSetup.Contains('AWS complete runner push is not supported')) 'AWS strict setup must pass completeness checks through to the provider.'
Write-Output 'Cloud discovery local tests passed.'

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAVBS4JEaAXURc2
# ziMn6kc+vuznYfhiK8NuQvAngD1g1qCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDQ
# XJkZMGU+7IkTPtXlMI7Z3/vQpMm0vKL2IkIhqiHvZTANBgkqhkiG9w0BAQEFAASC
# AgC7b9cHRy7wap16RxPGCMWIb5fklFScoGjV5/odeziTibmFvSXyT4u6x55euOyt
# 5LsmCc95s1qSvFQ2DaXcp/nrIwZzSQru8AOVKkCp3oltCUs2KbABNba5Qz+oZpli
# jzYN5ERxHcn61Bj0+O24qptCcZnKPe443/78XTRRGo/XHnUyuSvcmb/kApxXRMue
# 87pPPTMu53WT8v7P9owyjZXdlGINVaDAP83NsfxKHE2atJUzBWS97iGARu/sDmpf
# NfXEjBcw3qNQutK0+82J9OuyUwVGcQvJFnTP8wcOp5SWAoO7nSB3ray/FBh7QAIy
# FCEpojBabLYqnAGhy4eyPp56cFodOYUpEP3hfbhwqlHroCbfjtFTSprqO1TmhHIE
# xEOdkduAovVv5w3bNhAVdQs1DKB/wqb0b9RHAs+sOgZmvZQzC5DKHyKwup/zud6G
# ou/EgIy25X/nzOJcPmr3fw9dzhmbfVcOacvzLGXmQYgDm9yqHw380Jn7oKrNZG7E
# jnfcAXdM+Tp+n+GbxxmihJFrG9/pUGH/zOwoDRF2pkWeIgmke9RL2sm8D5hoQH/X
# 9DRaifRBmTZcECRkPkjASkhRs4p7HCSpLCgdQ/reD8voh5yIYTIfuA1b9BW5f7Jp
# fUK7EJ9P3cSToKg7FD0XU6rvNg2DlUo1mVi9cF4oHA7YIqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDIxOTU4NDBaMC8GCSqGSIb3DQEJBDEiBCDo0DrcgV4u
# szwffzOoLeQKSNIEbVaW/9fi7mwSCmr9RjANBgkqhkiG9w0BAQEFAASCAgB4Duwv
# HDKw2V3zrwE1G/a05C9bUzeZ1WW4LcVIup2A/GiKUGAG3CL6uzfu/S13wsR6FANZ
# Hnr7mHzLUVITh8dRydD6VKT3gyRQ6fQzm7XPMvTOpSN0hST30ausdoOj2b1Z4y95
# cvMDb8n6n8VrV2/I6knA8zyaqktssJcc95Llosd3mvSWnG3semk4hyTZIzm24XUP
# 1Gfmt3sUTYX8JQXq4NnRl9GQ7aKjwkTByNSew35WCo8PPrTojt323QQrNhkw2f6k
# LeYUsOqoiv1gVFhyLdhNjT7untxMfrd0clUy/QkzJvjQC0XJWOqIQh9B/6xu2sf3
# ChuijnOityIOrQjl0CFm4tsOSn5F6Kui1S8tBFl1h+Vz0qMZEoorlHIF0a8Lco9d
# 6ak0sTuJwEROPAbokQKLVK6IkfxBOMAjff7cQz/1wz1MEsLHEJ3Tf0oNPIRDm7jQ
# bfxQQuxNVTD32McflWnryyzHIPLzKJ89orh351YzC0PwjMVszLCKmQJX/txL5+hc
# xWCog6Wr9CsQ47vw+T1H98JAdrBkXvh4p8XR3yDNnSOhA3cATy1/KJ8TyBM48Pnm
# tiHpfch/nAF+3vsBCXgNo6bPbAVK0okLuQT8MRRJe9YFH/E+D8r2NcVDJqFUH3GZ
# +uzYk7HvjJ+KppBz0mpZu9T5yrTgbpM3a7OYVg==
# SIG # End signature block
