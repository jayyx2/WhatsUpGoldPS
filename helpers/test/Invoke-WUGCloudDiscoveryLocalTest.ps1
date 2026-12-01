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
    [pscustomobject]@{ Name = $Name; UniqueKey = $UniqueKey; Attributes = $Attributes }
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
        $rule = [pscustomobject]@{ name = "rule$suffix"; selfLink = 'https://example.invalid/rule' }
        return [pscustomobject]@{ kind = $kind; items = [pscustomobject]@{ 'regions/r1' = [pscustomobject]@{ forwardingRules = @($rule) } }; nextPageToken = $token }
    }
    throw "Unexpected URL: $Uri"
}

$gcpContext = [pscustomobject]@{ Credential = @{ AccessToken = 'mock'; Project = 'project-a' }; DeviceIP = 'project-a'; Options = @{ RequireCompletePush = $true } }
$items = @(& $script:providers.GCP $gcpContext)
Assert-CloudTest ($items.Count -eq 6) 'GCP must include both pages of all three collections'
Assert-CloudTest (@($script:requests | Where-Object { $_ -match 'pageToken=next%2B%2F%3D' }).Count -eq 3) 'GCP must encode and follow each token'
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
    if ($Uri -notmatch '/budgets\?') { throw "Unexpected Azure URL: $Uri" }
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

$script:strictSubscriptionId = '11111111-2222-3333-4444-555555555555'
function Get-AzureSubscriptionsREST {
    [pscustomobject]@{ State = 'Enabled'; SubscriptionId = $script:strictSubscriptionId; SubscriptionName = 'subscription' }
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
try { $null = @(& $script:providers.Azure $azureStrictContext) } catch { $failed = $_.Exception.Message -match 'Resource inventory is incomplete' }
Assert-CloudTest $failed 'Strict Azure discovery must reject a failed resource-group fallback instead of returning a partial subscription inventory'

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
function Get-OCIIdentityCompartmentsList {
    [CmdletBinding()]
    param($CompartmentId, $CompartmentIdInSubtree, $AccessLevel, $Page, $ConfigFile, $Profile, $Region, [switch]$FullResponse)
    if ($CompartmentId -ne 'tenancy' -or -not $CompartmentIdInSubtree -or $AccessLevel -ne 'ANY' -or
        $ConfigFile -ne 'config' -or $Profile -ne 'profile' -or $Region -ne 'region' -or -not $FullResponse) {
        throw 'OCI compartment request did not retain hierarchy or connection parameters.'
    }
    $script:ociPages += [string]$Page
    if ($script:ociMode -eq 'invalid') { return [pscustomobject]@{ OpcNextPage = $null } }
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
foreach ($mode in @('repeat', 'invalid', 'error')) {
    $script:ociMode = $mode
    $result = @(); $failed = $false
    try { $result = @(Get-OCICompartments @ociArgs) } catch { $failed = $true }
    Assert-CloudTest ($failed -and $result.Count -eq 0) "OCI must reject incomplete compartment inventory: $mode"
}
function Get-OCIComputeInstancesList {
    [CmdletBinding()]
    param($CompartmentId, $Region, $ConfigFile, $Profile, [switch]$FullResponse)
    [pscustomobject]@{ Items=@([pscustomobject]@{ Id='instance'; DisplayName='vm'; CompartmentId=$CompartmentId }); OpcNextPage=$null }
}
function Get-OCIComputeVnicAttachmentsList {
    [CmdletBinding()]
    param($CompartmentId, $InstanceId, $Region, $ConfigFile, $Profile, $Page, [switch]$FullResponse)
    if (-not $Page) { return [pscustomobject]@{ Items=@([pscustomobject]@{ LifecycleState='ATTACHED'; VnicId='secondary' }); OpcNextPage='next' } }
    if ($script:vnicFailure) { throw 'Synthetic attachment page failure.' }
    [pscustomobject]@{ Items=@([pscustomobject]@{ LifecycleState='ATTACHED'; VnicId='primary' }); OpcNextPage=$null }
}
function Get-OCIVirtualNetworkVnic {
    [CmdletBinding()]
    param($VnicId, $Region, $ConfigFile, $Profile)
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
$script:vnicFailure = $false

$script:ociMode = 'normal'
$script:ociScanned = @()
function Get-OCIComputeInstances {
    param($CompartmentId, $ConfigFile, $Profile, $Region)
    if ($Region -ne 'region') { throw 'OCI dashboard lost the selected region.' }
    $script:ociScanned += $CompartmentId
}
$null = @(Get-OCIDashboard @ociArgs -IncludeDBSystems $false -IncludeAutonomousDBs $false -IncludeLoadBalancers $false)
Assert-CloudTest (($script:ociScanned -join ',') -ceq 'tenancy,parent,nested') 'OCI dashboard must scan the root and nested compartments with a region override.'
function Connect-OCIProfile { param($ConfigFile, $Profile) }
function Get-OCIDBSystems { param($CompartmentId, $ConfigFile, $Profile, $Region) }
function Get-OCIAutonomousDatabases { param($CompartmentId, $ConfigFile, $Profile, $Region) }
function Get-OCILoadBalancers { param($CompartmentId, $ConfigFile, $Profile, $Region) }
$script:ociScanned = @()
$ociContext = [pscustomobject]@{
    Credential = @{ TenancyId='tenancy'; ConfigFile='config'; Profile='profile'; Region='region' }
    DeviceIP = 'tenancy'; Options = @{}
}
$null = @(& $script:providers.OCI $ociContext)
Assert-CloudTest (($script:ociScanned -join ',') -ceq 'tenancy,parent,nested') 'OCI provider must discover nested compartments in the selected region.'

$blockers = @{
    Azure = 'cannot prove.*every resource.*partial-permission response'
    OCI = 'regional and permission coverage is not proven'
}
foreach ($name in @('Azure', 'OCI')) {
    $failed = $false
    try { & (Join-Path $root "helpers\discovery\Setup-$name-Discovery.ps1") -RequireCompletePush -NonInteractive } catch { $failed = $_.Exception.Message -match 'complete runner push is not supported' -and $_.Exception.Message -match $blockers[$name] }
    Assert-CloudTest $failed "$name strict push must remain blocked for its specific inventory-completeness risk"
}
$awsSetup = Get-Content (Join-Path $root 'helpers\discovery\Setup-AWS-Discovery.ps1') -Raw
Assert-CloudTest ($awsSetup.Contains('-Options $discoveryOptions') -and -not $awsSetup.Contains('AWS complete runner push is not supported')) 'AWS strict setup must pass completeness checks through to the provider.'
Write-Output 'Cloud discovery local tests passed.'

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCB2XRBZJ77HUHv+
# AOCRG2kf8E3+rHmZlBmEPfR75j8Iv6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCCY
# U5n8oW7wplU/xeZPpPgAm0N95WfG/xeArQBCXOPsDTANBgkqhkiG9w0BAQEFAASC
# AgChWOr2BUGgYHSZN11tnPOijmzyuDzdSfzHQ0yI4SU2qvEmODjiVuXceb5YM/CP
# qnPkjG9psGRLH3TyMJW60EhyhsEPyNhBeZBv+1pnPYwf1bCYYoOij0tQw1waeqYm
# bqhQP0tvFuOluqlV/YFwj74/WDLYPCnp4Il5CTRmL/JYIFS8IzIYPPi2HRLycKK/
# xheNI+q5c3IdA8BnhOzDdfriW6WpcxStN0lfMfAzJsKv8mIRaWFSTz48xT/g1Cqq
# 24iqN2qQ0lrQHKfKEdFnj4/OaT9wAKEc3ZHu8uvWvN0n7JrxaKH6TeLtqyRT0zLa
# vAai8EqhC2Z1iFVxkw8XPvuiptF+n9PKyIY7GUhGM8Z6zutXf1BglZWhrPC73BXw
# ngOWamG3ML9pfQ9fQdJMf1A2XT5n8WF3EWJtCMczvzkJpng4ExwLeNa8CTVwQWgZ
# repMOKbn1+7mDH6Abnkp69EUZEbfwqtgCrpC7lVob44nsElqSBJLBiSJtHSdNHr1
# +cVaMgtLTqx0dBcSGRV9tvu0nlk689qfi5e1YYcIMHlFbR4x+QC5IFbkVbL3xRfx
# zKhWtYY42i+C8XoQ1XAUO1N29FsKDLRitXVLj2yDsHMQx4fzBzWHxOwkaq9BGmU0
# 4UdSJ1ST2lcHoexfTa9/74Bt5JHbBEfK6SPFGCvz//5jlqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjExMzAyMzMwNThaMC8GCSqGSIb3DQEJBDEiBCCZIX9I7dtv
# SHGY+q80sx0ge3aHVvek6ImIoOFpjXdzoDANBgkqhkiG9w0BAQEFAASCAgB0SdlK
# TTvUZPzdGa+g3ylV9WpfL3FZJOt3YK3oo8NxfkOOsyrBYCIkYlvzz75BlVKNIsIi
# LiQutzn2orMPKvej2YrTaxRZpbzxW2I1WGGjdzX85AD9JOjF990/a5w9H88lcvC6
# GGBTjTz1Omr4R87IthZX78wv/ztAwdPgRGvniZoNomprbFGsCXzjzsoiqZFGwgL2
# 0E1W1g5p0VRDou5GsBiY2KQhlkg9h97lD3Gciz84f4jttyNuH7joUrs90lI8Qs8H
# Mr+b9sVszq3QXA+jrRytcPFA8lk2Oy3oi1F/D1uRFmYRzoROGvLtGOb0Bs1VskZU
# o+e6pT4x45jkjwRl8Kf0wyH1kOaCluGFZzn+iTiLNCGEhiC9zqelTir3udpTHWKM
# /YJDZ+4jxW61FQ1/dok+z697VHsEp2qqj8zGN6VyqIjD4xVUJv3Z0/dCBWxZp3/k
# g1ElCCZAO+bO32SzKnrUYfxCpqzQSWFKVn6A9sMqVCQJSKfL1xBI1gPpx4Z6VtES
# GonkuUtNSCzPkD9s/PzzCGzNFriSRB/2GBmYBvOMzTv1kKSdE6J0eZN9VHPdewr4
# LqqPtv8BfoPCNquhy6rMCJao2GkKXnKvStgkyC2feDlqOMAElJ8OCdxBHKgLMGx8
# QuPK7+6wBwf4jZ3cRVNK8QJ05wNle9MeYhNSvQ==
# SIG # End signature block
