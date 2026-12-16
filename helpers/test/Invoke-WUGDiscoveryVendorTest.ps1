#requires -Version 5.1
<#
.SYNOPSIS
    Exercises F5 and Fortinet discovery and credential reuse without network access.
#>
$ErrorActionPreference = 'Stop'

class FortinetTestContext {
    [string]$Token
    [int]$Result = -1
    [double]$Value = -1
    [string] GetProperty([string]$name) {
        if ($name -eq 'CredRestAPI:Username') { return 'synthetic-user' }
        if ($name -ne 'CredRestAPI:Password') { throw 'Unexpected credential property.' }
        return $this.Token
    }
    [void] SetResult([int]$result, [string]$message) { $this.Result = $result }
    [void] SetValue([double]$value) { $this.Value = $value }
}

class FortinetTestResponse {
    [int]$StatusCode = 200
    [string]$Body
    [System.IO.Stream] GetResponseStream() {
        return [System.IO.MemoryStream]::new([System.Text.Encoding]::UTF8.GetBytes($this.Body))
    }
    [void] Dispose() {}
}

class FortinetTestRequest {
    [string]$Method
    [int]$Timeout
    [int]$ReadWriteTimeout
    [bool]$AllowAutoRedirect
    [object]$ServerCertificateValidationCallback
    [hashtable]$Headers = @{}
    [FortinetTestResponse]$Response
    [int]$Calls
    [object] GetResponse() { $this.Calls++; return $this.Response }
}

$discovery = Join-Path (Split-Path $PSScriptRoot -Parent) 'discovery'
. (Join-Path $discovery 'DiscoveryHelpers.ps1')
. (Join-Path $discovery 'DiscoveryProvider-F5.ps1')
. (Join-Path $discovery 'DiscoveryProvider-Fortinet.ps1')

function Assert-Test {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}

$script:empty = $false
$script:fail = $false
$script:seenCredential = $false
function Invoke-DiscoveryRestApi {
    param($Uri, $Credential, $BearerToken, $IgnoreCertificateErrors)
    if ($script:fail) { throw 'Mock endpoint failure' }
    if ($Uri -match '/mgmt/') {
        Assert-Test ($Credential -is [PSCredential]) 'F5 credential not supplied.'
        $script:seenCredential = $true
        if ($Uri -match '/ltm/virtual\?page=2$') { return [pscustomobject]@{ items = @([pscustomobject]@{ fullPath = '/Common/vs2' }) } }
        if ($Uri -match '/ltm/virtual$') {
            if ($script:empty) { return [pscustomobject]@{ kind = 'tm:ltm:virtual:virtualcollectionstate' } }
            return [pscustomobject]@{ items = @([pscustomobject]@{ fullPath = '/Common/vs1' }); nextLink = 'https://localhost/mgmt/tm/ltm/virtual?page=2' }
        }
        if ($Uri -match '/ltm/pool$') { return [pscustomobject]@{ items = @() } }
        if ($Uri -match '/ltm/virtual/stats$') {
            return '{"entries":{"vs1":{"nestedStats":{"entries":{"clientside.curConns":{"value":12}}}},"vs2":{"nestedStats":{"entries":{"clientside.curConns":{"value":8}}}}}}' | ConvertFrom-Json
        }
        if ($Uri -match '/ltm/pool/stats$') {
            return '{"entries":{"pool1":{"nestedStats":{"entries":{"activeMemberCnt":{"value":3},"status.availabilityState":{"description":"available"}}}},"pool2":{"nestedStats":{"entries":{"activeMemberCnt":{"value":2},"status.availabilityState":{"description":"available"}}}}}}' | ConvertFrom-Json
        }
        if ($Uri -match '/virtual/~Common~(vs1|vs2)/stats$') {
            $entries = @{ 'status.availabilityState' = @{ description = 'available' }; 'clientside.curConns' = @{ value = if ($Matches[1] -eq 'vs1') { 12 } else { 'NaN' } } }
            return [pscustomobject]@{ entries = [pscustomobject]@{ 'https://localhost/stats' = [pscustomobject]@{ nestedStats = [pscustomobject]@{ entries = [pscustomobject]$entries } } } }
        }
        return [pscustomobject]@{ entries = [pscustomobject]@{} }
    }
    Assert-Test ($BearerToken -eq 'mock-secret') 'Fortinet token not supplied.'
    $script:seenCredential = $true
    if ($Uri -match '/system/status$') { return [pscustomobject]@{ status = 'success'; results = [pscustomobject]@{ hostname = 'fw'; version = 'test' } } }
    if ($Uri -match '/system/interface') { return [pscustomobject]@{ status = 'success'; results = [pscustomobject]@{ port1 = @{} } } }
    if ($Uri -match '/resource/usage') { return [pscustomobject]@{ status = 'success'; results = [pscustomobject]@{ cpu = @(@{ current = 42 }); mem = @(@{ current = 'NaN' }) } } }
    if ($Uri -match '/license/status') { throw 'Mock optional endpoint failure' }
    if ($Uri -match '/virtual-wan/health-check') { return '{"status":"success","results":{"ping":{"wan1":{"status":"up","child_intfs":{"tunnel1":{"status":"up"}}}}}}' | ConvertFrom-Json }
    return [pscustomobject]@{ status = 'success'; results = @() }
}

$password = ConvertTo-SecureString 'mock-password' -AsPlainText -Force
$credential = [PSCredential]::new('mock-user', $password)
$script:testCredential = $credential
$f5 = @(Invoke-Discovery -ProviderName F5 -Target 'f5.example' -Credential @{ PSCredential = $credential })
Assert-Test $script:seenCredential 'F5 discovery did not call API.'
Assert-Test (@($f5 | Where-Object { $_.Name -like 'F5 VS Availability*' }).Count -eq 2) 'F5 pagination omitted virtual servers.'
Assert-Test (@($f5 | Where-Object { $_.Name -like 'F5 VS Connections*' }).Count -eq 1) 'F5 accepted a non-finite sample.'
Assert-Test (@($f5 | Where-Object { $_.Name -like 'F5 Total VS Connections*' -and $_.MonitorType -eq 'PowerShell' }).Count -eq 1) 'F5 omitted aggregate connections.'
Assert-Test (@($f5 | Where-Object { $_.Name -like 'F5 Pool Active Members*' -and $_.MonitorType -eq 'PowerShell' }).Count -eq 1) 'F5 omitted aggregate active pool members.'
Assert-Test (@($f5 | Where-Object { $_.Name -like 'F5 Pool Availability*' -and $_.MonitorType -eq 'PowerShell' }).Count -eq 1) 'F5 omitted pool resource health.'
$f5Perf = $f5 | Where-Object { $_.Name -like 'F5 VS Connections*' } | Select-Object -First 1
Assert-Test ($f5Perf.MonitorParams.RestApiJsonPath.StartsWith('$')) 'F5 performance JSONPath lacks root.'
$Context = [FortinetTestContext]::new()
$Context.Token = 'synthetic-password'
$script:fortinetRequest = [FortinetTestRequest]::new()
$script:fortinetRequest.Response = [FortinetTestResponse]::new()
$script:fortinetRequest.Response.Body = '{"entries":{"one":{"nestedStats":{"entries":{"clientside.curConns":{"value":12}}}},"two":{"nestedStats":{"entries":{"clientside.curConns":{"value":8}}}}}}'
$requestExpression = "[System.Net.HttpWebRequest]::Create('https://mock/api')"
$f5Script = (Get-F5AggregateMonitorScript -Url 'https://mock/api' -Metric 'clientside.curConns').Replace($requestExpression, '$script:fortinetRequest')
& ([scriptblock]::Create($f5Script))
$expectedAuth = 'Basic ' + [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes('synthetic-user:synthetic-password'))
Assert-Test ($Context.Value -eq 20 -and $script:fortinetRequest.Headers[[System.Net.HttpRequestHeader]::Authorization] -eq $expectedAuth -and -not $script:fortinetRequest.AllowAutoRedirect) 'F5 aggregate did not sum and authenticate safely.'
Assert-Test (-not $f5Script.Contains('synthetic-password')) 'F5 aggregate embedded the credential in the monitor script.'
$script:fortinetRequest.Response.Body = '{"entries":{"one":{"nestedStats":{"entries":{"clientside.curConns":{"value":12}}}},"two":{"nestedStats":{"entries":{}}}}}'
$failed = $false
try { & ([scriptblock]::Create($f5Script)) } catch { $failed = $true }
Assert-Test $failed 'F5 aggregate silently accepted an incomplete result.'
$script:fortinetRequest.Response.Body = '{"entries":{"one":{"nestedStats":{"entries":{"clientside.curConns":{"value":"NaN"}}}}}}'
$failed = $false
try { & ([scriptblock]::Create($f5Script)) } catch { $failed = $true }
Assert-Test $failed 'F5 aggregate accepted a non-finite result.'
$script:fortinetRequest.Response.Body = '{"entries":{}}'
$failed = $false
try { & ([scriptblock]::Create($f5Script)) } catch { $failed = $true }
Assert-Test $failed 'F5 aggregate fabricated a value for an empty result.'
$script:fortinetRequest.Response.Body = '{"entries":{"one":{"nestedStats":{"entries":{"activeMemberCnt":{"value":0}}}},"two":{"nestedStats":{"entries":{"activeMemberCnt":{"value":2}}}}}}'
$f5PoolScript = (Get-F5AggregateMonitorScript -Url 'https://mock/api' -Metric 'activeMemberCnt').Replace($requestExpression, '$script:fortinetRequest')
& ([scriptblock]::Create($f5PoolScript))
Assert-Test ($Context.Value -eq 2) 'F5 pool aggregate did not preserve zero values.'
$f5HealthScript = (Get-F5PoolHealthMonitorScript -Url 'https://mock/api').Replace($requestExpression, '$script:fortinetRequest')
$script:fortinetRequest.Response.Body = '{"entries":{"one":{"nestedStats":{"entries":{"status.availabilityState":{"description":"available"}}}},"two":{"nestedStats":{"entries":{"status.availabilityState":{"description":"available"}}}}}}'
& ([scriptblock]::Create($f5HealthScript))
Assert-Test ($Context.Result -eq 0) 'F5 healthy pools were not reported up.'
$script:fortinetRequest.Response.Body = $script:fortinetRequest.Response.Body.Replace('"available"}}}}}}', '"offline"}}}}}}')
& ([scriptblock]::Create($f5HealthScript))
Assert-Test ($Context.Result -eq 1) 'F5 offline pool was not reported down.'
$script:fortinetRequest.Response.Body = '{"entries":{"one":{"nestedStats":{"entries":{}}}}}'
& ([scriptblock]::Create($f5HealthScript))
Assert-Test ($Context.Result -eq 1) 'F5 malformed pool health was not reported down.'
$script:empty = $true
$empty = @(Invoke-Discovery -ProviderName F5 -Target 'f5.example' -Credential @{ PSCredential = $credential })
Assert-Test (@($empty | Where-Object { $_.Name -like 'F5 VS Availability*' }).Count -eq 0) 'Empty F5 inventory yielded virtual servers.'
$script:fail = $true
Assert-Test (@(Invoke-Discovery -ProviderName F5 -Target 'f5.example' -Credential @{ PSCredential = $credential } -ErrorAction Continue).Count -eq 0) 'Failed F5 discovery yielded a plan.'
$script:fail = $false
Assert-Test (@(Invoke-Discovery -ProviderName F5 -Target 'f5.example' -ErrorAction Continue).Count -eq 0) 'F5 accepted missing credentials.'

$script:seenCredential = $false
$forti = @(Invoke-Discovery -ProviderName Fortinet -Target 'fw.example' -Credential @{ ApiToken = 'mock-secret' })
Assert-Test $script:seenCredential 'Fortinet discovery did not call API.'
Assert-Test (@($forti | Where-Object { $_.Name -like 'FortiGate CPU*' }).Count -eq 1) 'Fortinet omitted numeric CPU sample.'
Assert-Test (@($forti | Where-Object { $_.Name -like 'FortiGate SD-WAN Link Status*' }).Count -eq 1) 'Fortinet omitted SD-WAN link health.'
Assert-Test (@($forti | Where-Object { $_.Name -like 'FortiGate Memory*' -or $_.Name -like 'FortiGate License*' }).Count -eq 0) 'Fortinet retained invalid or failed monitors.'
Assert-Test (@($forti | Where-Object { $_.Name -like '*required*' }).Count -eq 0) 'Fortinet created unrequested resource monitors.'
Assert-Test (($forti | ConvertTo-Json -Depth 20) -notmatch 'mock-secret') 'Fortinet plan exposed its token.'
foreach ($item in $forti) {
    Assert-Test ($item.MonitorType -eq 'PowerShell' -and $item.Name.EndsWith(' [PowerShell]')) 'Fortinet plan did not use distinct PowerShell monitors.'
    $scriptText = if ($item.ItemType -eq 'ActiveMonitor') { $item.MonitorParams.PowerShellScriptText } else { $item.MonitorParams.ScriptText }
    Assert-Test ($scriptText -match "GetProperty\('CredRestAPI:Password'\)" -and $scriptText -notmatch '%Credential.Password%') 'Fortinet monitor did not use its device REST credential.'
    $tokens = $null; $errors = $null
    [void][System.Management.Automation.Language.Parser]::ParseInput($scriptText, [ref]$tokens, [ref]$errors)
    Assert-Test ($errors.Count -eq 0) 'Generated Fortinet monitor script did not parse.'
}
$Context = [FortinetTestContext]::new()
$Context.Token = 'synthetic'
$script:fortinetRequest = [FortinetTestRequest]::new()
$script:fortinetRequest.Response = [FortinetTestResponse]::new()
$script:fortinetRequest.Response.Body = '{"status":"success","results":{"cpu":[{"current":42}]}}'
$requestExpression = "[System.Net.HttpWebRequest]::Create('https://mock/api')"
$activeScript = (Get-FortinetMonitorScript -Url 'https://mock/api').Replace($requestExpression, '$script:fortinetRequest')
& ([scriptblock]::Create($activeScript))
Assert-Test ($Context.Result -eq 0 -and $script:fortinetRequest.Headers[[System.Net.HttpRequestHeader]::Authorization] -eq 'Bearer synthetic' -and -not $script:fortinetRequest.AllowAutoRedirect) 'Fortinet active monitor did not authenticate securely.'
$script:fortinetRequest.Response.StatusCode = 302
& ([scriptblock]::Create($activeScript))
Assert-Test ($Context.Result -eq 1) 'Fortinet active monitor accepted an HTTP redirect.'
$script:fortinetRequest.Response.StatusCode = 200
$sdwanScript = (Get-FortinetMonitorScript -Url 'https://mock/api' -HealthCheck Sdwan).Replace($requestExpression, '$script:fortinetRequest')
$script:fortinetRequest.Response.Body = '{"status":"success","results":{"ping":{"wan1":{"status":"up","child_intfs":{"child1":{"status":"up"}}}}}}'
& ([scriptblock]::Create($sdwanScript))
Assert-Test ($Context.Result -eq 0) 'Fortinet healthy SD-WAN links were not reported up.'
$script:fortinetRequest.Response.Body = '{"status":"success","results":{"ping":{"wan1":{"status":"up","child_intfs":{"child1":{"status":"down"}}}}}}'
& ([scriptblock]::Create($sdwanScript))
Assert-Test ($Context.Result -eq 1) 'Fortinet down SD-WAN child link was not reported down.'
$script:fortinetRequest.Response.Body = '{"status":"success","results":{"ping":{"wan1":{}}}}'
& ([scriptblock]::Create($sdwanScript))
Assert-Test ($Context.Result -eq 1) 'Fortinet malformed SD-WAN health was not reported down.'
$required = @(Invoke-Discovery -ProviderName Fortinet -Target 'fw.example' -Credential @{ ApiToken = 'mock-secret' } -Options @{
    RequiredVpnTunnels = @("branch'one"); RequiredHaMembers = @('fw-b')
    RequiredLicenseStatuses = @('forticare.support.enhanced=licensed')
})
$cases = @(
    @{ Pattern = '*VPN active tunnel*'; Healthy = '{"status":"success","results":[{"name":"branch''one"}]}'; Down = '{"status":"success","results":[]}' }
    @{ Pattern = '*HA member presence*'; Healthy = '{"status":"success","results":[{"hostname":"fw-b"}]}'; Down = '{"status":"success","results":[{"hostname":"fw-a"}]}' }
    @{ Pattern = '*License status*'; Healthy = '{"status":"success","results":{"forticare":{"support":{"enhanced":{"status":"licensed"}}}}}'; Down = '{"status":"success","results":{"forticare":{"support":{"enhanced":{"status":"expired"}}}}}' }
)
foreach ($case in $cases) {
    $matched = @($required | Where-Object { $_.Name -like $case.Pattern })
    Assert-Test ($matched.Count -eq 1) "Fortinet omitted a required resource monitor: $($case.Pattern)."
    $monitor = $matched[0].MonitorParams.PowerShellScriptText.Replace("[System.Net.HttpWebRequest]::Create('https://fw.example:443/api/v2/monitor/vpn/ipsec')", '$script:fortinetRequest')
    $monitor = $monitor.Replace("[System.Net.HttpWebRequest]::Create('https://fw.example:443/api/v2/monitor/system/ha-statistics/select/')", '$script:fortinetRequest')
    $monitor = $monitor.Replace("[System.Net.HttpWebRequest]::Create('https://fw.example:443/api/v2/monitor/license/status')", '$script:fortinetRequest')
    foreach ($sample in @(@{ Body = $case.Healthy; Result = 0 }, @{ Body = $case.Down; Result = 1 }, @{ Body = '{"status":"success","results":null}'; Result = 1 })) {
        $script:fortinetRequest.Response.Body = $sample.Body
        & ([scriptblock]::Create($monitor))
        Assert-Test ($Context.Result -eq $sample.Result) "Fortinet required resource check produced $($Context.Result), expected $($sample.Result) for $($case.Pattern): $($sample.Body)."
    }
    $script:fortinetRequest.Response.Body = '{"status":"success","results":[{"name":"branch''one"},{}]}'
    $vpnMonitor = @($required | Where-Object { $_.Name -like '*VPN active tunnel*' })[0].MonitorParams.PowerShellScriptText.Replace("[System.Net.HttpWebRequest]::Create('https://fw.example:443/api/v2/monitor/vpn/ipsec')", '$script:fortinetRequest')
    & ([scriptblock]::Create($vpnMonitor))
    Assert-Test ($Context.Result -eq 1) 'Fortinet VPN check accepted a malformed result after a match.'
}
$script:fortinetRequest.Response.Body = '{"status":"success","results":{"cpu":[{"current":42}]}}'
$metricScript = (Get-FortinetMonitorScript -Url 'https://mock/api' -Metric cpu).Replace($requestExpression, '$script:fortinetRequest')
& ([scriptblock]::Create($metricScript))
Assert-Test ($Context.Value -eq 42) 'Fortinet performance monitor did not report the numeric sample.'
$script:fortinetRequest.Response.Body = '{"status":"success","results":{"cpu":[{"current":"NaN"}]}}'
$failed = $false
try { & ([scriptblock]::Create($metricScript)) } catch { $failed = $true }
Assert-Test $failed 'Fortinet performance monitor accepted a non-finite value.'
$Context.Token = ''
$calls = $script:fortinetRequest.Calls
& ([scriptblock]::Create($activeScript))
Assert-Test ($Context.Result -eq 1 -and $script:fortinetRequest.Calls -eq $calls) 'Fortinet active monitor did not fail safely without a credential.'
Assert-Test (@(Invoke-Discovery -ProviderName Fortinet -Target 'fw.example' -ErrorAction Continue).Count -eq 0) 'Fortinet accepted missing credentials.'
foreach ($provider in @('F5', 'Fortinet')) {
    $tokens = $null; $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Join-Path $discovery "Setup-$provider-Discovery.ps1"), [ref]$tokens, [ref]$errors)
    Assert-Test ($errors.Count -eq 0) "$provider setup did not parse."
    $wugServer = @($ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq 'WUGServer' })
    Assert-Test ($wugServer.Count -eq 1 -and -not $wugServer[0].DefaultValue) "$provider setup cannot use WUG AutoConnect by default."
    $build = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.ForEachStatementAst] -and
        $node.Extent.Text -match '^foreach \(\$item in \$plan\)' }, $true))
    $rows = @($ast.FindAll({ param($node) $node -is [System.Management.Automation.Language.ForEachStatementAst] -and
        $node.Extent.Text -match '^foreach \(\$key in \$devicePlan.Keys\)' -and $node.Extent.Text -match '\$dashboardRows \+=' }, $true))
    Assert-Test ($build.Count -eq 1 -and $rows.Count -eq 1) "$provider setup dashboard loops were not found."
    $plan = if ($provider -eq 'F5') { $f5 } else { $forti }
    $devicePlan = [ordered]@{}; $dashboardRows = @()
    . ([scriptblock]::Create($build[0].Extent.Text))
    . ([scriptblock]::Create($rows[0].Extent.Text))
    Assert-Test ($dashboardRows.Count -eq $plan.Count) "$provider dashboard omitted plan rows."
}
Write-Output 'PASS: mocked F5 and Fortinet discovery'

$script:credentials = @()
$script:assigned = @()
$script:creates = 0
$script:assigns = 0
$script:lookupFails = $false
function Get-WUGDevice { [CmdletBinding()] param($DeviceId) return [pscustomobject]@{ id = 7; displayName = 'test-device' } }
function Get-WUGCredential {
    [CmdletBinding()] param($Type, $SearchValue, $View)
    if ($script:lookupFails) { throw 'Mock credential lookup failure' }
    return $script:credentials
}
function Add-WUGCredential {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($Name, $Type, $RestApiUsername, $RestApiPassword, $RestApiAuthType)
    $script:creates++
    if ($null -ne $script:events) { $script:events.Add('credential') }
    $script:credentials = @([pscustomobject]@{ id = 99; name = $Name })
    return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 99 }) }
}
function Get-WUGDeviceCredential { [CmdletBinding()] param($DeviceId, $Type) return $script:assigned }
function Set-WUGDeviceCredential {
    [CmdletBinding(SupportsShouldProcess = $true)] param($DeviceId, $CredentialId, [switch]$Assign)
    $script:assigns++
    if (-not $script:ignoreCredentialAssignment) { $script:assigned = @([pscustomobject]@{ id = $CredentialId }) }
}
function Set-WUGDeviceAttribute {
    [CmdletBinding(SupportsShouldProcess = $true)] param($DeviceId, $Name, $Value)
    if ($script:failAttribute) { return }
    return [pscustomobject]@{ name = $Name; value = $Value }
}
foreach ($run in 1, 2) {
    $created = New-WUGDiscoveryCredential -DeviceId 7 -ProviderName F5 -Username 'mock-user' -Password 'mock-password' -Confirm:$false
    Assert-Test ($created.CredentialId -eq 99) 'WUG credential ID not resolved.'
}
Assert-Test ($script:creates -eq 1 -and $script:assigns -eq 1) 'Repeat credential push created or assigned duplicates.'
$script:lookupFails = $true
$blocked = $false
try { New-WUGDiscoveryCredential -DeviceId 7 -ProviderName F5 -Username 'mock-user' -Password 'mock-password' -Confirm:$false }
catch { $blocked = $true }
Assert-Test ($blocked -and $script:creates -eq 1 -and $script:assigns -eq 1) 'Failed credential lookup did not block writes.'
$script:lookupFails = $false
Write-Output 'PASS: mocked credential creation and repeat push'

$script:activeLibrary = @{}; $script:perfLibrary = @{}
$script:events = [Collections.Generic.List[string]]::new()
$script:deviceExists = $false
$script:failMonitorCreate = $false
$script:monitorAssignments = @{}
function Get-WUGAPIResponse { [CmdletBinding()] param($Uri, $Method) }
function Get-WUGMonitorLibraryMap {
    param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames)
    $library = if ($Type -eq 'active') { $script:activeLibrary } else { $script:perfLibrary }
    if (-not $AsObject) { return $library }
    $objects = @{}
    foreach ($name in $library.Keys) {
        $bags = if ($script:powerShellDefinition -and $Type -eq 'active') {
            @([pscustomobject]@{ name = 'PowerShell:ScriptText'; value = '$Context.SetResult(0,"ok")' },
                [pscustomobject]@{ name = 'PowerShell:ScriptType'; value = '2' })
        } elseif ($script:powerShellDefinition) {
            @([pscustomobject]@{ name = 'Script:ScriptText'; value = '$Context.SetValue(1)' },
                [pscustomobject]@{ name = 'Script:ScriptType'; value = '2' })
        } elseif ($Type -eq 'active') {
            @([pscustomobject]@{ name = 'MonRestApi:RestUrl'; value = 'https://fixture/active' },
                [pscustomobject]@{ name = 'MonRestApi:HttpMethod'; value = 'GET' },
                [pscustomobject]@{ name = 'MonRestApi:HttpTimeoutMs'; value = '10000' },
                [pscustomobject]@{ name = 'MonRestApi:IgnoreCertErrors'; value = '0' },
                [pscustomobject]@{ name = 'MonRestApi:UseAnonymousAccess'; value = '0' },
                [pscustomobject]@{ name = 'MonRestApi:CustomHeader'; value = '' },
                [pscustomobject]@{ name = 'MonRestApi:DownIfResponseCodeIsIn'; value = '[]' },
                [pscustomobject]@{ name = 'MonRestApi:ComparisonList'; value = '[]' },
                [pscustomobject]@{ name = 'Cred:Type'; value = '8192' })
        } else {
            @([pscustomobject]@{ name = 'RdcRestApi:RestUrl'; value = 'https://fixture/perf' },
                [pscustomobject]@{ name = 'RdcRestApi:JsonPath'; value = '$.value' },
                [pscustomobject]@{ name = 'RdcRestApi:HttpMethod'; value = 'GET' },
                [pscustomobject]@{ name = 'RdcRestApi:HttpTimeoutMs'; value = '10000' },
                [pscustomobject]@{ name = 'RdcRestApi:IgnoreCertErrors'; value = '0' },
                [pscustomobject]@{ name = 'RdcRestApi:UseAnonymousAccess'; value = '1' },
                [pscustomobject]@{ name = 'RdcRestApi:CustomHeader'; value = '' })
        }
        if ($script:badDefinition) { $bags[0].value = 'https://wrong' }
        if ($script:badMethod -and -not $script:powerShellDefinition) {
            ($bags | Where-Object { $_.name -like '*:HttpMethod' }).value = 'POST'
        }
        $classId = if ($Type -eq 'active') { 'f0610672-d515-4268-bd21-ac5ebb1476ff' } else { '987bb6a4-70f4-4f46-97c6-1c9dd1766437' }
        if ($script:badClass) { $classId = 'wrong-class' }
        $objects[$name] = [pscustomobject]@{
            id = $library[$name]; propertyBags = $bags
            monitorTypeInfo = [pscustomobject]@{ baseType = $Type; classId = $classId }
        }
    }
    return $objects
}
function Add-WUGActiveMonitor {
    [CmdletBinding(SupportsShouldProcess = $true)] param($Name, $Type, $RestApiUrl, $PowerShellScriptText)
    $script:events.Add('active'); $script:activeLibrary[$Name] = 101; return 101
}
function Add-WUGPerformanceMonitor {
    [CmdletBinding(SupportsShouldProcess = $true)] param($Name, $Type, $RestApiUrl, $RestApiJsonPath, $ScriptText)
    if ($script:failMonitorCreate) { throw 'Mock performance monitor creation failure' }
    $script:events.Add('performance'); $script:perfLibrary[$Name] = 201
    return [pscustomobject]@{ Success = $true; MonitorId = 201 }
}
function Find-WUGDiscoveryDeviceMatch {
    param($Name, $Address, [switch]$Strict)
    $script:events.Add('lookup')
    return [pscustomobject]@{ Found = $script:deviceExists; LookupFailed = ($Address -eq $script:failedDeviceLookup); Device = [pscustomobject]@{ id = 7 } }
}
function Add-WUGDeviceTemplate {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($displayName, $DeviceAddress, $Hostname, $NoDefaultActiveMonitor, $CredentialRestApi, $ActiveMonitors, $PerformanceMonitors,
        $ActiveMonitorPollingIntervalSeconds, $PerformanceMonitorPollingIntervalMinutes)
    Assert-Test ($ActiveMonitors.Count -eq 1 -and $PerformanceMonitors.Count -eq 1) 'New device omitted library monitors.'
    Assert-Test ($ActiveMonitorPollingIntervalSeconds -eq 300 -and $PerformanceMonitorPollingIntervalMinutes -eq 5) 'New device omitted polling intervals.'
    $script:events.Add('device'); $script:deviceExists = $true
    return [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 7 }) }
}
function Sync-WUGDiscoveryMonitorAssignments {
    param($DeviceId, $Type, $MonitorId, $PollingIntervalSeconds, $PerfPollingIntervalMinutes, [switch]$VerifyOnly)
    if ($VerifyOnly) {
        $script:events.Add("verify-$Type")
        if ($script:failVerification) { return [pscustomobject]@{ Assigned = 0; Skipped = 0; Failed = 1 } }
        return [pscustomobject]@{ Assigned = 0; Skipped = @($MonitorId).Count; Failed = 0 }
    }
    $script:events.Add("assign-$Type")
    if ($script:failAssignment) { return [pscustomobject]@{ Assigned = 0; Skipped = 0; Failed = 1 } }
    $key = "$DeviceId-$Type"
    if ($script:monitorAssignments.ContainsKey($key)) { return [pscustomobject]@{ Assigned = 0; Skipped = 1; Failed = 0 } }
    $script:monitorAssignments[$key] = $true
    return [pscustomobject]@{ Assigned = 1; Skipped = 0; Failed = 0 }
}
function Sync-WUGDiscoveryDeviceAttributes { param($DeviceId, $Attributes) return [pscustomobject]@{ Updated = 0; Unchanged = 0; Failed = 0 } }

foreach ($provider in @('F5', 'Fortinet')) {
    $script:credentials = @(); $script:assigned = @(); $script:creates = 0; $script:assigns = 0
    $script:activeLibrary = @{}; $script:perfLibrary = @{}; $script:deviceExists = $false; $script:monitorAssignments = @{}
    $script:events.Clear()
    $target = '192.0.2.1'
    $plan = @(
        [pscustomobject]@{ Name = "$provider active"; ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'; MonitorParams = @{ RestApiUrl = 'https://fixture/active' }; DeviceIP = $target; DeviceId = 1; Attributes = @{} }
        [pscustomobject]@{ Name = "$provider performance"; ItemType = 'PerformanceMonitor'; MonitorType = 'RestApi'; MonitorParams = @{ RestApiUrl = 'https://fixture/perf'; RestApiJsonPath = '$.value' }; DeviceIP = $target; DeviceId = 1; Attributes = @{} }
    )
    $providerCredential = if ($provider -eq 'F5') { @{ PSCredential = $credential } } else { @{ ApiToken = 'mock-secret' } }
    $first = Start-WUGDiscovery -ProviderName $provider -Target $target -Credential $providerCredential -Plan $plan -NonInteractive -Confirm:$false
    Assert-Test (($script:events -join ',') -eq 'lookup,credential,active,performance,lookup,device,assign-active,assign-performance,verify-active,verify-performance') "$provider push steps were out of order: $($script:events -join ',')."
    Assert-Test ($first.ActiveCreated -eq 1 -and $first.PerfCreated -eq 1 -and $first.Assigned -eq 2) "$provider first push summary is incorrect."
    $script:events.Clear()
    $second = Start-WUGDiscovery -ProviderName $provider -Target $target -Credential $providerCredential -Plan $plan -NonInteractive -Confirm:$false
    Assert-Test (($script:events -join ',') -eq 'lookup,assign-active,assign-performance,verify-active,verify-performance') "$provider repeat push created duplicates."
    Assert-Test ($second.ActiveCreated -eq 0 -and $second.PerfCreated -eq 0 -and $second.Assigned -eq 0 -and $script:creates -eq 1 -and $script:assigns -eq 1) "$provider repeat push was not idempotent."
}
Write-Output 'PASS: mocked F5 and Fortinet push ordering and repeat synchronization'

$script:credentials = @(); $script:assigned = @(); $script:activeLibrary = @{}; $script:perfLibrary = @{}
$script:deviceExists = $false; $script:failMonitorCreate = $true; $script:events.Clear()
$blocked = $false
try { Start-WUGDiscovery -ProviderName F5 -Target $target -Credential @{ PSCredential = $credential } -Plan $plan -NonInteractive -Confirm:$false }
catch { $blocked = $true }
Assert-Test ($blocked -and @($script:events | Where-Object { $_ -eq 'lookup' }).Count -eq 1 -and -not $script:events.Contains('device') -and -not $script:events.Contains('assign-active')) 'Library creation failure did not prevent device writes.'
Write-Output 'PASS: failed monitor creation blocks device creation'

$script:failMonitorCreate = $false; $script:events.Clear()
$null = Start-WUGDiscovery -ProviderName F5 -Target $target -Credential @{ PSCredential = $credential } -Plan $plan -NonInteractive -WhatIf
Assert-Test ($script:events.Count -eq 0) 'WhatIf made WUG changes.'
$unsafePlan = @([pscustomobject]@{
    Name = 'Unsafe header'; ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'
    MonitorParams = @{ RestApiCustomHeader = 'Authorization:Bearer %Credential.Password%' }
    DeviceId = 1; DeviceIP = '192.0.2.1'; Attributes = @{}
})
$blocked = $false
try { Start-WUGDiscovery -ProviderName Fortinet -Target '192.0.2.1' -Credential @{ ApiToken = 'mock-secret' } -Plan $unsafePlan -NonInteractive -Confirm:$false }
catch { $blocked = $_.Exception.Message -like '*credential substitution*' }
Assert-Test ($blocked -and $script:events.Count -eq 0) 'Unsafe header authentication was not blocked before writes.'
$blocked = $false
try { Invoke-WUGDiscoverySync -Plan $unsafePlan -Confirm:$false }
catch { $blocked = $_.Exception.Message -like '*credential substitution*' }
Assert-Test ($blocked -and $script:events.Count -eq 0) 'Direct sync accepted unverified header authentication.'
Write-Output 'PASS: unverified header authentication is blocked'

$script:events.Clear()
$blocked = $false
try {
    Start-WUGDiscovery -ProviderName F5 -Target @($target, '192.0.2.2') -Credential @{ PSCredential = $credential } -Plan $plan -NonInteractive -Confirm:$false
}
catch { $blocked = $_.Exception.Message -like '*did not cover target*' }
Assert-Test ($blocked -and $script:events.Count -eq 0) 'Incomplete target coverage did not prevent WUG writes.'

$secondItem = $plan[0].PSObject.Copy()
$secondItem.DeviceIP = '192.0.2.2'
$script:events.Clear()
$script:deviceExists = $false
$script:failedDeviceLookup = '192.0.2.2'
$blocked = $false
try {
    Start-WUGDiscovery -ProviderName F5 -Target @($target, '192.0.2.2') -Credential @{ PSCredential = $credential } -Plan @($plan + $secondItem) -NonInteractive -Confirm:$false
}
catch { $blocked = $_.Exception.Message -like '*Device lookup failed*' }
$script:failedDeviceLookup = $null
Assert-Test ($blocked -and -not $script:events.Contains('device')) 'A later device lookup failure did not prevent device creation.'
$script:deviceExists = $true

$script:assigned = @()
$script:ignoreCredentialAssignment = $true
$blocked = $false
try { Start-WUGDiscovery -ProviderName F5 -Target $target -Credential @{ PSCredential = $credential } -Plan $plan -NonInteractive -Confirm:$false }
catch { $blocked = $_.Exception.Message -like '*was not assigned*' }
$script:ignoreCredentialAssignment = $false
Assert-Test $blocked 'Unconfirmed credential assignment did not fail the push.'

$script:failAttribute = $true
$blocked = $false
try { Start-WUGDiscovery -ProviderName F5 -Target $target -Credential @{ PSCredential = $credential } -Plan $plan -NonInteractive -Confirm:$false }
catch { $blocked = $_.Exception.Message -like '*Attribute*not confirmed*' }
$script:failAttribute = $false
Assert-Test $blocked 'Unconfirmed discovery attribute did not fail the push.'
$script:failAssignment = $true
$blocked = $false
try { Start-WUGDiscovery -ProviderName F5 -Target $target -Credential @{ PSCredential = $credential } -Plan $plan -NonInteractive -Confirm:$false }
catch { $blocked = $_.Exception.Message -like '*partially updated*' }
$script:failAssignment = $false
Assert-Test $blocked 'Assignment failures did not fail the push.'
$script:failVerification = $true
$blocked = $false
try { Start-WUGDiscovery -ProviderName F5 -Target $target -Credential @{ PSCredential = $credential } -Plan $plan -NonInteractive -Confirm:$false }
catch { $blocked = $_.Exception.Message -like '*verify*monitor assignments*' }
$script:failVerification = $false
Assert-Test $blocked 'Unconfirmed monitor assignments did not fail the push.'
foreach ($case in @('badDefinition', 'badMethod', 'badClass')) {
    Set-Variable -Name $case -Scope Script -Value $true
    $script:events.Clear()
    $blocked = $false
    try { Start-WUGDiscovery -ProviderName F5 -Target $target -Credential @{ PSCredential = $credential } -Plan $plan -NonInteractive -Confirm:$false }
    catch { $blocked = $_.Exception.Message -like '*missing or different*' -or $_.Exception.Message -like '*different REST monitor class*' }
    finally { Set-Variable -Name $case -Scope Script -Value $false }
    Assert-Test ($blocked -and ($script:events -join ',') -eq 'lookup') "Mismatched library monitor ($case) did not prevent WUG writes."
}
$script:activeLibrary = @{}; $script:perfLibrary = @{}; $script:powerShellDefinition = $true
$scriptPlan = @(
    [pscustomobject]@{ Name = 'script active'; ItemType = 'ActiveMonitor'; MonitorType = 'PowerShell'; MonitorParams = @{ PowerShellScriptText = '$Context.SetResult(0,"ok")' }; DeviceIP = $target; DeviceId = 0; Attributes = @{} }
    [pscustomobject]@{ Name = 'script perf'; ItemType = 'PerformanceMonitor'; MonitorType = 'PowerShell'; MonitorParams = @{ ScriptText = '$Context.SetValue(1)' }; DeviceIP = $target; DeviceId = 0; Attributes = @{} }
)
$null = Start-WUGDiscovery -ProviderName Fortinet -Target $target -Credential @{ ApiToken = 'mock-secret' } -Plan $scriptPlan -NonInteractive -Confirm:$false
$script:badDefinition = $true
$blocked = $false
try { Start-WUGDiscovery -ProviderName Fortinet -Target $target -Credential @{ ApiToken = 'mock-secret' } -Plan $scriptPlan -NonInteractive -Confirm:$false }
catch { $blocked = $_.Exception.Message -like '*missing or different*' }
$script:badDefinition = $false; $script:powerShellDefinition = $false
Assert-Test $blocked 'Mismatched PowerShell monitor script was accepted.'
Write-Output 'PASS: incomplete coverage and unconfirmed writes fail safely'

& {
    function Connect-WUGServer {
        [CmdletBinding()] param([switch]$AutoConnect, [switch]$IgnoreSSLErrors)
        Assert-Test $AutoConnect 'Non-interactive WUG connection did not use AutoConnect.'
        $global:WhatsUpServerBaseURI = 'https://saved.example:9644'
    }
    $previousUri = $global:WhatsUpServerBaseURI
    $previousHeaders = $global:WUGBearerHeaders
    try {
        $global:WhatsUpServerBaseURI = $null
        $global:WUGBearerHeaders = $null
        Assert-Test (Connect-WUGDiscoveryServer -WUGServer 'saved.example' -NonInteractive -ErrorAction Stop) 'Matching saved WUG server was rejected.'
        $blocked = $false
        try { Connect-WUGDiscoveryServer -WUGServer 'other.example' -NonInteractive -ErrorAction Stop }
        catch { $blocked = $_.Exception.Message -like '*does not match*' }
        Assert-Test $blocked 'Mismatched saved WUG server was accepted.'
    }
    finally {
        $global:WhatsUpServerBaseURI = $previousUri
        $global:WUGBearerHeaders = $previousHeaders
    }
}
Write-Output 'PASS: non-interactive WUG connection verifies the requested server'

& {
    $tokens = $null; $errors = $null
    $ast = [Management.Automation.Language.Parser]::ParseFile((Join-Path $discovery 'DiscoveryHelpers.ps1'), [ref]$tokens, [ref]$errors)
    foreach ($name in @('Get-WUGMonitorLibraryMap', 'Sync-WUGDiscoveryMonitorAssignments')) {
        $definition = $ast.Find({ param($node) $node -is [Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $name }, $true)
        . ([scriptblock]::Create($definition.Extent.Text))
    }
    function Get-WUGAPIResponse {
        [CmdletBinding()] param($Uri, $Method)
        if ($Uri -match '/devices/') { return [pscustomobject]@{ data = @([pscustomobject]@{ monitorTypeId = 101 }) } }
        switch ($script:libraryCase) {
            'duplicate' { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @([pscustomobject]@{ id = 1; name = 'same' }, [pscustomobject]@{ id = 2; name = 'same' }) } } }
            'errors' { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @(); errors = @('fixture error') } } }
            'missing' { return [pscustomobject]@{ data = [pscustomobject]@{} } }
            'repeated-page' { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @() }; paging = [pscustomobject]@{ nextPageId = 'same' } } }
        }
    }
    function Add-WUGActiveMonitorToDevice { throw 'VerifyOnly must not assign monitors.' }
    function Add-WUGPerformanceMonitorToDevice { throw 'VerifyOnly must not assign monitors.' }
    foreach ($case in @('duplicate', 'errors', 'missing', 'repeated-page')) {
        $script:libraryCase = $case
        $blocked = $false
        try { $null = Get-WUGMonitorLibraryMap -Type active -RejectDuplicateNames }
        catch { $blocked = $true }
        Assert-Test $blocked "Strict library lookup accepted $case."
    }
    $verification = Sync-WUGDiscoveryMonitorAssignments -DeviceId 7 -Type active -MonitorId @(101,102) -VerifyOnly
    Assert-Test ($verification.Skipped -eq 1 -and $verification.Failed -eq 1 -and $verification.Assigned -eq 0) 'Read-only assignment verification did not detect a missing monitor.'
}
Write-Output 'PASS: strict library reads and read-only assignment verification'

$fixture = Join-Path $env:TEMP ('wug-vendor-setup-' + [guid]::NewGuid().ToString('N'))
try {
    $fixtureDiscovery = Join-Path $fixture 'helpers\discovery'
    $fixtureReports = Join-Path $fixture 'helpers\reports'
    $null = New-Item -ItemType Directory -Path $fixtureDiscovery, $fixtureReports -Force
    foreach ($file in @('DiscoveryHelpers.ps1', 'DiscoveryProvider-F5.ps1', 'DiscoveryProvider-Fortinet.ps1',
            'Setup-F5-Discovery.ps1', 'Setup-Fortinet-Discovery.ps1')) {
        Copy-Item -LiteralPath (Join-Path $discovery $file) -Destination (Join-Path $fixtureDiscovery $file)
    }
    Copy-Item -LiteralPath (Join-Path (Split-Path $discovery -Parent) 'DiscoveryCertificateValidation.ps1') -Destination (Split-Path $fixtureDiscovery -Parent)
    Copy-Item -LiteralPath (Join-Path (Split-Path $discovery -Parent) 'reports\DashboardPublishingHelpers.ps1') -Destination $fixtureReports
    $apiMock = (Get-Command Invoke-DiscoveryRestApi -CommandType Function).Definition
    $overrides = @'

function Resolve-DiscoveryCredential {
    param($Name, $CredType, $ProviderLabel, $NonInteractive, $AutoUse)
    if ($CredType -eq 'PSCredential') { return $global:vendorFixtureCredential }
    return 'mock-secret'
}
function Connect-WUGDiscoveryServer { param($WUGServer, $WUGCredential, $NonInteractive) return $true }
function Start-WUGDiscovery {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param($ProviderName, $Target, $ApiPort, $Plan, $Credential, $NonInteractive,
        $PollingIntervalSeconds, $PerfPollingIntervalMinutes)
    $global:vendorFixturePlan = @($Plan)
    $global:vendorFixtureProvider = $ProviderName
    return [pscustomobject]@{ Failed = 0 }
}
'@
    $helperPath = Join-Path $fixtureDiscovery 'DiscoveryHelpers.ps1'
    $helperText = [IO.File]::ReadAllText($helperPath)
    $helperText = $helperText.Replace('# SIG # Begin signature block', "`r`nfunction Invoke-DiscoveryRestApi {`r`n$apiMock`r`n}`r`n$overrides`r`n# SIG # Begin signature block")
    [IO.File]::WriteAllText($helperPath, $helperText, [Text.Encoding]::UTF8)
    $global:vendorFixtureCredential = $credential
    function Import-Module { [CmdletBinding()] param($Name, [switch]$Force) }
    foreach ($provider in @('F5', 'Fortinet')) {
        $global:vendorFixturePlan = @()
        $parameters = @{
            Target = if ($provider -eq 'F5') { 'f5.example' } else { 'fw.example' }
            Action = 'PushToWUG'; NonInteractive = $true; OutputPath = $fixture
            PlanOutputPath = (Join-Path $fixture "$provider-plan.clixml")
        }
        if ($provider -eq 'Fortinet') {
            $parameters.RequiredVpnTunnels = @('branch-one')
            $parameters.RequiredHaMembers = @('fw-b')
            $parameters.RequiredLicenseStatuses = @('support=licensed')
        }
        $null = & (Join-Path $fixtureDiscovery "Setup-$provider-Discovery.ps1") @parameters
        Assert-Test ($global:vendorFixtureProvider -eq $provider -and $global:vendorFixturePlan.Count -gt 0) "$provider setup did not pass its discovered plan to the push."
        $runnerPlan = @(foreach ($item in (Import-Clixml -LiteralPath $parameters.PlanOutputPath)) { $item })
        Assert-Test ($runnerPlan.Count -eq $global:vendorFixturePlan.Count) "$provider setup omitted items from its runner plan."
        Assert-Test ((Get-Content -LiteralPath $parameters.PlanOutputPath -Raw) -notmatch 'mock-secret|mock-password') "$provider runner plan exposed a credential."
        if ($provider -eq 'Fortinet') {
            foreach ($pattern in @('*VPN active tunnel branch-one*', '*HA member presence fw-b*', '*License status support=licensed*')) {
                Assert-Test (@($global:vendorFixturePlan | Where-Object { $_.Name -like $pattern }).Count -eq 1) "Fortinet setup lost required check '$pattern'."
            }
        }
    }
    Write-Output 'PASS: actual F5 and Fortinet setup discovery forwards the original plan'
}
finally {
    Remove-Item -LiteralPath $fixture -Recurse -Force -ErrorAction SilentlyContinue
    Remove-Variable -Name vendorFixtureCredential, vendorFixturePlan, vendorFixtureProvider -Scope Global -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath Function:\Import-Module -ErrorAction SilentlyContinue
}

. (Join-Path (Split-Path (Split-Path $PSScriptRoot -Parent) -Parent) 'functions\Add-WUGDeviceTemplate.ps1')
function Get-WUGAPIResponse {
    [CmdletBinding()] param($Uri, $Method, $Body, $MaxRetries)
    $script:templateBody = $Body | ConvertFrom-Json
    $script:templateRetries = $MaxRetries
    return [pscustomobject]@{ data = [pscustomobject]@{ idMap = @([pscustomobject]@{ resultId = 7 }) } }
}
$global:WhatsUpServerBaseURI = 'https://mock'
$null = Add-WUGDeviceTemplate -displayName 'mock' -DeviceAddress '192.0.2.1' -ActiveMonitors @('active') `
    -PerformanceMonitors @('performance') -ActiveMonitorPollingIntervalSeconds 300 -PerformanceMonitorPollingIntervalMinutes 5 -Confirm:$false
$template = $script:templateBody.templates[0]
Assert-Test ($template.activeMonitors[0].pollingInterval -eq '300') 'Active template pollingInterval was not serialized in seconds.'
Assert-Test ($template.performanceMonitors[0].pollingInterval -eq '5') 'Performance template pollingInterval was not serialized in minutes.'
Assert-Test (-not $template.performanceMonitors[0].PSObject.Properties['pollingIntervalMinutes']) 'Template used an unsupported pollingIntervalMinutes field.'
Assert-Test ($script:templateRetries -eq 0) 'Device template creation allowed unsafe transient retries.'
Write-Output 'PASS: template polling intervals use WUG API fields'

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBou/Ix8oHSGxMk
# Ej3eMp1Z/KwPTklwd4AzM7vKgYBX1aCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDT
# uAR08Rpdfxp5LTkJebTWgw7ICk33apxCI3sX+JwxKDANBgkqhkiG9w0BAQEFAASC
# AgCNYa2icIWEpMBHsoFSa6bTv4OxMABYxU4cdcvca4mxujrusgTcKaxifoV+V0i/
# YYw/39n5CTiU0lN2f5NBJ5gbcUtItoMlj7flSWzYZpwg9r3fhIhI9jw7rkw7IhD1
# TmW7zKzIf5HQqQh9dkWcnYGaqpSxCE1M+KMEjfEmOWp4bK6l+ztJ8Q+esD1l9xox
# gd6PtvdVD4RJCk2lguCG6gwZ+j927Fz+8cuRJxLvDlV9mpbN1QhRMktOldkopo9M
# HEQBV2R0akNpZoYCkvq2UjbVLKN0WqPhFf8EW9qPqP/RyL39TngwoG231GSDYZzd
# O3E4JTM0E1doHYtRkfIQtGTg/ZQKsYZceODDkQYzIWjyEOGutyNpc2X2Ho4PBnG+
# fL2O3ZOwWiuTkWc1daS3N4AlnPoTEkGNKMsCaxLMbjM09jSQrYf6xKrj5VvMAZZg
# j9EkNJCpL8jHZNmbAlW2HkOwnJ2Ps5Czi1GTjd8O43Hp0rXXVJx3f/CIWIAkCG06
# 43tTqufaewxHmDMGnOk7mI47B7qrGbRJvDacG0hYQBv4r45cqeh6QVmWdYAnRoBy
# ZYvo3FAZaCHL/I3Q78F+cz7DZd92irV3MYLEj5NR6gvPxoZ53s7pgb8kDXY+EQCb
# ozaxOiqyaxmb2WTi+kICEWxyne0Y0IdknOnO5vW4LcoznaGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTYwMDA4MjBaMC8GCSqGSIb3DQEJBDEiBCDuw+bpXQdb
# 3pf68oYK5d1FxjTSSyijf+s+AHvcNEMjHDANBgkqhkiG9w0BAQEFAASCAgCQ+8TQ
# 9JxerOUWjAN8fDDsuGes2BFJTeya35qMgUHnJDqaZ9iKByU4/Z7Fl5pluaxLLQZM
# 04Y7YMFlt22gkVNayeQ8qDK6ipVybiUVoM3U9NWQjGEHNMrvv0AceOKTnSTUHb8g
# mUerIJCGzE/zLN8zMVB/oREbsrx8yvdy3SMlt9/2wjwv6Ys5TgS81uLS4lFyIXQs
# LOEEgGMaduj8U9XJzlm3dwUvKadViJmMaGXicq8T3Km1pewKhsPCecpbzBK8Udda
# JD6OnFrlTRzcsBEOPC0L65UfwgnBdiBb4OM8lN3aCEE5XjX7sNFRijRSJoN9Go8q
# BADP8pAQspA5ac2aSwZfzK9ZXOtkLz0hkzydHJLaWljI5GukWwZBVDU2X50jJgd2
# zPtjxbDi2ho6qbiSm0tpZNV5fIQUgUXgrtTMMpSRnTN9QvcgQdHkYXUoQdvUCuRT
# SFNBUCxYqu7Numf1T5C42HspHzlNqWa4mpMqmY/aTNtR7LIa3eWB/MFVLopm3HAR
# D0vzEth5CZ4A3rIuMuouOVFd8wHFgkVCRI7gFxtS4dmKj4x80iEioFOoW+7adtlB
# 6bYq14v9uoSoCt4NNn3ZJZJ5AESd2T5kEca3Zjjvu0sscbf0RcikisQRTBoWpjhi
# nResFDG2Saofn8/jl/V12ytrkrP67JmTj2oALQ==
# SIG # End signature block
