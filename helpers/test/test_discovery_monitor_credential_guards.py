"""Offline checks for the LoadMaster and Proxmox strict-push safety boundary."""

import base64
import json
import subprocess
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]


def powershell(script):
    encoded = base64.b64encode((script + "\nexit 0").encode("utf-16le")).decode("ascii")
    result = subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
        cwd=str(ROOT),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=60,
    )
    if result.returncode:
        raise AssertionError(result.stdout + "\n" + result.stderr)
    return result.stdout


class CredentialGuardTests(unittest.TestCase):
    def test_loadmaster_existing_performance_assignment_preflight(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
$global:WhatsUpServerBaseURI = 'https://wug.invalid'
$item = [pscustomobject]@{ ItemType='PerformanceMonitor'; Name='test-perf'; UniqueKey='LM:host:443:perf:vs:1:Connections' }
$device = [pscustomobject]@{ Identity='LM:host:443:device:vs:1'; Items=@($item) }
function Assert-LoadMasterWUGProvisionPlan { param($Plan, $CredentialIdByScope) return $device }
function Get-LoadMasterWUGDeviceMatches {
    param($DevicePlan)
    [pscustomobject]@{ Identity=$device.Identity; Match='Existing'; DeviceId=4 }
}
function Get-WUGMonitorLibraryMap {
    param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames)
    if ($Type -eq 'performance') { return @{ 'test-perf'=[pscustomobject]@{ id=7; name='test-perf' } } }
    return @{}
}
function Assert-WUGDiscoveryRestMonitor { param($Item, $Monitor) }
function Get-WUGAPIResponse {
    param($Uri, $Method, $MaxRetries)
    if ($Uri -match '/credentials/9\?') { return [pscustomobject]@{ data=[pscustomobject]@{ id=9; type='rest api' } } }
    if ($Uri -match '/devices/4/credentials/') { return [pscustomobject]@{ data=@([pscustomobject]@{ id=9 }) } }
    if ($Uri -match '/devices/4/monitors/') {
        return [pscustomobject]@{ data=@([pscustomobject]@{ id=8; monitorTypeId=7; monitorTypeName='test-perf'; type='performance' }); paging=[pscustomobject]@{ size=1 } }
    }
    if ($Uri -match '/monitors/-/assignments/') { return [pscustomobject]@{ data=@(); paging=[pscustomobject]@{ size=0 } } }
    throw "Unexpected URI: $Uri"
}
$result = Invoke-LoadMasterWUGProvision -Plan @($item) -CredentialIdByScope @{ 'LM:host:443'=9 } -WhatIf
if (-not $result.Planned) { throw 'Existing performance assignment did not pass preflight.' }
"""
        powershell(script)

    def test_loadmaster_library_sync_checks_existing_and_accepts_performance_result(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
$global:maps = @{ active=@{}; performance=@{} }
$global:creates = 0
function Assert-LoadMasterWUGProvisionPlan { param($Plan, $CredentialIdByScope) }
function Get-WUGMonitorLibraryMap {
    param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames)
    if (-not $AsObject -or -not $RejectDuplicateNames) { throw 'Expected strict library read.' }
    return $global:maps[$Type]
}
function Assert-WUGDiscoveryRestMonitor {
    param($Item, $Monitor)
    if ($Monitor.marker -ne $Item.UniqueKey) { throw 'Monitor definition conflict.' }
}
function Add-WUGActiveMonitor {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param($Type, $Name)
    $global:creates++
    $global:maps.active[$Name] = [pscustomobject]@{ name=$Name; id=10; marker='active-key' }
    return 10
}
function Add-WUGPerformanceMonitor {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param($Type, $Name)
    $global:creates++
    $global:maps.performance[$Name] = [pscustomobject]@{ name=$Name; id=11; marker='perf-key' }
    return [pscustomobject]@{ Success=$true; MonitorName=$Name; MonitorId=11 }
}
$plan = @(
    [pscustomobject]@{ Name='active'; ItemType='ActiveMonitor'; UniqueKey='active-key'; MonitorParams=@{} },
    [pscustomobject]@{ Name='perf'; ItemType='PerformanceMonitor'; UniqueKey='perf-key'; MonitorParams=@{} }
)
$first = Sync-LoadMasterWUGMonitorLibrary -Plan $plan -CredentialIdByScope @{} -Confirm:$false
if ($first.Created -ne 2 -or $global:creates -ne 2) { throw 'Monitor creation did not accept the performance result.' }
$second = Sync-LoadMasterWUGMonitorLibrary -Plan $plan -CredentialIdByScope @{} -Confirm:$false
if ($second.Created -ne 0 -or $global:creates -ne 2) { throw 'Existing monitors were recreated.' }
$global:maps.performance.perf.marker = 'foreign'
try {
    $null = Sync-LoadMasterWUGMonitorLibrary -Plan $plan -CredentialIdByScope @{} -Confirm:$false
    throw 'Monitor definition conflict was accepted.'
}
catch { if ($_.Exception.Message -eq 'Monitor definition conflict was accepted.') { throw } }
if ($global:creates -ne 2) { throw 'A monitor was created after a preflight conflict.' }
"""
        powershell(script)

    def test_loadmaster_appliance_health_is_reconciled_and_opt_out_is_respected(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
$global:WhatsUpServerBaseURI = 'https://wug.invalid'
$scope = 'LM:fixture.invalid:443'
$key = "${scope}:active:health"
$item = [pscustomobject]@{
    ProviderName='LoadMaster'; ItemType='ActiveMonitor'; MonitorType='RestApi'; UniqueKey=$key; Name='appliance'
    AssignmentEnabled=$true; ObservedHealthStatus='Up'; AssignmentComment=(Get-LoadMasterHealthAssignmentMarker -UniqueKey $key)
    HealthInventoryIssueCount=0; HealthInventoryIssues='[]'; HealthInventoryObservedAtUtc=[DateTime]::UtcNow.ToString('o')
    HealthInventoryServiceKeys='[]'; MonitorParams=@{ RestApiUseAnonymous='0'; RestApiUrl='https://fixture.invalid:443/accessv2?cmd=stats' }
}
$global:assignment = [pscustomobject]@{
    device=[pscustomobject]@{ id='3' }; id='7'; type='active'; monitorTypeId='9'; monitorTypeName='appliance'
    monitorTypeClassId='f0610672-d515-4268-bd21-ac5ebb1476ff'; enabled=$false
    active=[pscustomobject]@{ comment=$item.AssignmentComment }
}
$global:updates = 0
function Get-WUGMonitorLibraryMap { param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames) return @{ appliance=[pscustomobject]@{ id='9' } } }
function Assert-WUGDiscoveryRestMonitor { param($Item, $Monitor) }
function Get-WUGAPIResponse {
    param($Uri, $Method, $Body, $MaxRetries)
    if ($Uri -match '/monitors/-/assignments/-') { return [pscustomobject]@{ data=@($global:assignment); paging=[pscustomobject]@{ size=1 } } }
    if ($Uri -match '/credentials/-') { return [pscustomobject]@{ data=@([pscustomobject]@{ id='42' }) } }
    if ($Method -eq 'GET') { return [pscustomobject]@{ data=$global:assignment } }
    if ($Method -eq 'PUT') {
        $global:updates++
        $global:assignment.enabled = (ConvertFrom-Json -InputObject $Body).enabled
        return [pscustomobject]@{ data=[pscustomobject]@{ success=$true } }
    }
    throw 'Unexpected request.'
}
$result = Sync-LoadMasterHealthAssignments -Plan @($item) -CredentialIdByScope @{ $scope=42 } -Confirm:$false
if ($result.Updated -ne 1 -or -not $global:assignment.enabled) { throw 'Appliance health was not enabled.' }
$global:assignment.enabled = $false
$global:assignment.active.comment = Get-LoadMasterHealthAssignmentMarker -UniqueKey $key -OptOut
$result = Sync-LoadMasterHealthAssignments -Plan @($item) -CredentialIdByScope @{ $scope=42 } -Confirm:$false
if ($result.OptedOut -ne 1 -or $global:assignment.enabled -or $global:updates -ne 1) { throw 'Appliance opt-out was not respected.' }
"""
        powershell(script)

    def test_loadmaster_provision_plan_rejects_unsafe_and_incomplete_inputs(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
$scope = 'LM:fixture.invalid:443'
$key = "${scope}:active:vs:1"
$common = @{ 'LoadMaster.ApiHost'='fixture.invalid'; 'LoadMaster.ApiPort'='443' }
$a = $common.Clone(); $a['LoadMaster.DeviceType'] = 'Appliance'
$v = $common.Clone(); $v['LoadMaster.DeviceType'] = 'VirtualService'; $v['LoadMaster.VSIndex'] = '1'; $v['LoadMaster.VSAddress'] = '192.0.2.1'
$params = @{ RestApiUrl='https://fixture.invalid:443/accessv2?cmd=stats'; RestApiMethod='GET'
    RestApiUseAnonymous='0'; RestApiTimeoutMs='10000'; RestApiIgnoreCertErrors='1'
    RestApiDownIfResponseCodeIsIn='[400,401,403,404,500,502,503]'; RestApiComparisonList='[]' }
$healthParams = $params.Clone(); $healthParams.RestApiUrl = 'https://fixture.invalid:443/accessv2?cmd=showvs&vs=1'
$healthParams.RestApiComparisonList = ConvertTo-Json -InputObject @(@{ JsonPathQuery="['Status']"; AttributeType=1; ComparisonType=2; CompareValue='Down' }) -Compress
$appliance = [pscustomobject]@{ ProviderName='LoadMaster'; DeviceIP='fixture.invalid'; UniqueKey="${scope}:active:health"
    Name='fixture appliance'; ItemType='ActiveMonitor'; MonitorType='RestApi'; Attributes=$a; MonitorParams=$params
    AssignmentEnabled=$true; ObservedHealthStatus='Up'; AssignmentComment=(Get-LoadMasterHealthAssignmentMarker -UniqueKey "${scope}:active:health")
    HealthInventoryIssueCount=0; HealthInventoryIssues='[]'; HealthInventoryObservedAtUtc=[DateTime]::UtcNow.ToString('o')
    HealthInventoryServiceKeys=(ConvertTo-Json -InputObject @($key) -Compress) }
$health = [pscustomobject]@{ ProviderName='LoadMaster'; DeviceIP='fixture.invalid'; UniqueKey=$key
    Name='fixture health'; ItemType='ActiveMonitor'; MonitorType='RestApi'; Attributes=$v; MonitorParams=$healthParams
    AssignmentEnabled=$false; ObservedHealthStatus='Disabled'; AssignmentComment=(Get-LoadMasterHealthAssignmentMarker -UniqueKey $key) }
$ids = @{ $scope=42 }
if (@(Assert-LoadMasterWUGProvisionPlan -Plan @($appliance,$health) -CredentialIdByScope $ids).Count -ne 2) {
    throw 'Valid provisioning plan was rejected.'
}
$freshHealth = $health.PSObject.Copy()
$freshHealth.AssignmentEnabled = $true; $freshHealth.ObservedHealthStatus = 'Up'
Assert-LoadMasterProvisionPlanUnchanged -OriginalPlan @($appliance,$health) -FreshPlan @($appliance,$freshHealth) -CredentialIdByScope $ids
$changed = $freshHealth.PSObject.Copy(); $changed.Name = 'changed name'
try {
    Assert-LoadMasterProvisionPlanUnchanged -OriginalPlan @($appliance,$health) -FreshPlan @($appliance,$changed) -CredentialIdByScope $ids
    throw 'Changed monitor identity was accepted.'
}
catch { if ($_.Exception.Message -eq 'Changed monitor identity was accepted.') { throw } }
foreach ($case in 'apikey', 'anonymous', 'missingService', 'stale', 'badState', 'badMarker', 'badComparison', 'wrongCredential') {
    $a2 = $appliance.PSObject.Copy(); $h2 = $health.PSObject.Copy()
    $a2.MonitorParams = $appliance.MonitorParams.Clone(); $h2.MonitorParams = $health.MonitorParams.Clone()
    $caseIds = $ids.Clone()
    switch ($case) {
        'apikey' { $a2.MonitorParams.RestApiUrl += '&apikey=secret' }
        'anonymous' { $h2.MonitorParams.RestApiUseAnonymous = '1' }
        'missingService' { $a2.HealthInventoryServiceKeys = '[]' }
        'stale' { $a2.HealthInventoryObservedAtUtc = [DateTime]::UtcNow.AddMinutes(-6).ToString('o') }
        'badState' { $h2.AssignmentEnabled = $true }
        'badMarker' { $h2.AssignmentComment = 'foreign' }
        'badComparison' { $h2.MonitorParams.RestApiComparisonList = '[]' }
        'wrongCredential' { $caseIds[$scope] = 0 }
    }
    $rejected = $false
    try { $null = @(Assert-LoadMasterWUGProvisionPlan -Plan @($a2,$h2) -CredentialIdByScope $caseIds) }
    catch { $rejected = $true }
    if (-not $rejected) { throw "Unsafe provisioning plan accepted: $case" }
}
"""
        powershell(script)

    def test_loadmaster_device_matching_rejects_conflicts_and_failed_reads(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
$global:WhatsUpServerBaseURI = 'https://wug.invalid'
$items = foreach ($index in 1, 2) {
    [pscustomobject]@{
        ProviderName = 'LoadMaster'; DeviceIP = 'lm.example'; UniqueKey = "LM:lm.example:443:active:vs:$index"
        Name = "vs$index"; ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'
        Attributes = @{ 'LoadMaster.DeviceType' = 'VirtualService'; 'LoadMaster.ApiHost' = 'lm.example'
            'LoadMaster.ApiPort' = '443'; 'LoadMaster.VSIndex' = "$index"; 'LoadMaster.VSAddress' = '192.0.2.1' }
    }
}
$plan = @(Get-LoadMasterDevicePlan -Plan $items)
function Get-WUGAPIResponse {
    param($Uri, $Method, $MaxRetries)
    if ($Method -ne 'GET') { throw 'Unexpected WUG write.' }
    if ($global:case -eq 'failure') { throw 'Simulated lookup failure.' }
    if ($Uri -match 'device-groups') {
        $devices = @(
            [pscustomobject]@{ id = 1; name = $plan[0].WUGName; networkAddress = '192.0.2.1' },
            [pscustomobject]@{ id = 2; name = 'other'; networkAddress = '192.0.2.1' }
        )
        switch ($global:case) {
            'unmarked' { }
            'renamed' { $devices[0].name = 'renamed' }
            'address' { $devices[0].networkAddress = '192.0.2.9' }
            'duplicateName' { $devices[1].name = $plan[0].WUGName }
        }
        $second = $Uri -match 'pageId=next'
        $entry = if ($second) { $devices[1] } else { $devices[0] }
        $paging = [pscustomobject]@{ size = 1; nextPageId = $(if ($second) { $null } else { 'next' }) }
        if ($global:case -eq 'repeat') { $paging.nextPageId = 'next' }
        if ($global:case -eq 'short') { $paging.size = 2 }
        return [pscustomobject]@{ data = [pscustomobject]@{ devices = @($entry) }; paging = $paging }
    }
    if ($Uri -match '/devices/(\d+)/attributes/') {
        $id = [int]$Matches[1]
        if ($global:case -eq 'attributeFailure' -and $id -eq 2) { throw 'Simulated attribute failure.' }
        $value = if ($id -eq 1 -and $global:case -ne 'unmarked') { $plan[0].OwnershipMarker }
                 elseif ($id -eq 2 -and $global:case -eq 'duplicateMarker') { $plan[0].OwnershipMarker }
                 else { $null }
        $attributes = @()
        if ($value) { $attributes = @([pscustomobject]@{ name = 'DiscoveryHelper.LoadMaster.Identity'; value = $value }) }
        if ($global:case -eq 'malformed' -and $id -eq 1) {
            return [pscustomobject]@{ data = $attributes[0]; paging = [pscustomobject]@{ size = 1 } }
        }
        return [pscustomobject]@{ data = $attributes; paging = [pscustomobject]@{ size = $attributes.Count } }
    }
    throw 'Unexpected request.'
}
$global:case = 'valid'
$result = @(Get-LoadMasterWUGDeviceMatches -DevicePlan $plan)
if ($result.Count -ne 2 -or $result[0].Match -ne 'Existing' -or $result[0].DeviceId -ne 1 -or
    $result[1].Match -ne 'NotFound' -or $null -ne $result[1].DeviceId) {
    throw 'Matching did not keep shared addresses separate.'
}
foreach ($global:case in 'unmarked', 'renamed', 'address', 'duplicateName', 'duplicateMarker', 'failure', 'attributeFailure', 'repeat', 'short', 'malformed') {
    $rejected = $false
    try { $null = @(Get-LoadMasterWUGDeviceMatches -DevicePlan $plan) }
    catch { $rejected = $true }
    if (-not $rejected) { throw "Unsafe case accepted: $global:case" }
}
"""
        powershell(script)

    def test_loadmaster_device_plan_keeps_shared_addresses_separate(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
function New-FixtureItem($key, $kind, $address, $vs, $rs, $hostName, $port) {
    $a = @{ 'LoadMaster.DeviceType' = $kind; 'LoadMaster.ApiHost' = $hostName; 'LoadMaster.ApiPort' = "$port" }
    switch ($kind) {
        'VirtualService' { $a['LoadMaster.VSIndex'] = "$vs"; $a['LoadMaster.VSAddress'] = $address }
        'SubVirtualService' { $a['LoadMaster.VSIndex'] = "$vs" }
        'RealServer' { $a['LoadMaster.ParentVSIndex'] = "$vs"; $a['LoadMaster.RSIndex'] = "$rs"; $a['LoadMaster.RSAddress'] = $address }
    }
    [pscustomobject]@{ ProviderName = 'LoadMaster'; DeviceIP = $hostName; UniqueKey = $key
        Name = $key; ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'; Attributes = $a }
}
$host1 = 'lm.example'; $host2 = 'lm2.example'
$items = @(
    (New-FixtureItem 'LM:lm.example:443:active:health' 'Appliance' '' '' '' $host1 443),
    (New-FixtureItem 'LM:lm.example:443:active:vs:1' 'VirtualService' '192.0.2.1' 1 '' $host1 443),
    (New-FixtureItem 'LM:lm.example:443:active:vs:2' 'VirtualService' '192.0.2.1' 2 '' $host1 443),
    (New-FixtureItem 'LM:lm.example:443:active:subvs:10' 'SubVirtualService' '' 10 '' $host1 443),
    (New-FixtureItem 'LM:lm.example:443:active:rs:1:7' 'RealServer' '192.0.2.1' 1 7 $host1 443),
    (New-FixtureItem 'LM:lm.example:443:active:rs:2:7' 'RealServer' '192.0.2.1' 2 7 $host1 443),
    (New-FixtureItem 'LM:lm2.example:443:active:vs:1' 'VirtualService' '192.0.2.1' 1 '' $host2 443),
    (New-FixtureItem 'LM:lm.example:8443:active:vs:1' 'VirtualService' '192.0.2.1' 1 '' $host1 8443)
)
$devices = @(Get-LoadMasterDevicePlan -Plan $items)
if ($devices.Count -ne 8 -or @($devices | Select-Object -ExpandProperty Identity -Unique).Count -ne 8 -or
    @($devices | Select-Object -ExpandProperty WUGName -Unique).Count -ne 8 -or
    @($devices | Select-Object -ExpandProperty OwnershipMarker -Unique).Count -ne 8) {
    throw 'Shared IPs or multiple scopes collapsed distinct devices.'
}
if (@($devices | Where-Object { $_.Address -eq '192.0.2.1' }).Count -ne 6) { throw 'Device addresses were not preserved.' }
$again = @(Get-LoadMasterDevicePlan -Plan @($items | Sort-Object UniqueKey -Descending))
foreach ($device in $devices) {
    $match = @($again | Where-Object { $_.Identity -eq $device.Identity })
    if ($match.Count -ne 1 -or $match[0].WUGName -cne $device.WUGName -or $match[0].OwnershipMarker -cne $device.OwnershipMarker -or
        $device.WUGName.Length -gt 150) { throw 'Device identity changed with order or exceeds WUG limits.' }
}
$extra = New-FixtureItem 'LM:lm.example:443:perf:vs:1:Connections' 'VirtualService' '192.0.2.1' 1 '' $host1 443
$extra.ItemType = 'PerformanceMonitor'
$grouped = @(Get-LoadMasterDevicePlan -Plan @($items[1], $extra))
if ($grouped.Count -ne 1 -or $grouped[0].Items.Count -ne 2) { throw 'One service was not grouped onto one device.' }
foreach ($badCase in @('address', 'key', 'provider')) {
    $bad = $extra.PSObject.Copy()
    $bad.Attributes = $extra.Attributes.Clone()
    switch ($badCase) {
        'address' { $bad.Attributes['LoadMaster.VSAddress'] = '192.0.2.99' }
        'key' { $bad.UniqueKey = 'LM:lm.example:443:perf:vs:2:Connections' }
        'provider' { $bad.ProviderName = 'other' }
    }
    try { Get-LoadMasterDevicePlan -Plan @($items[1], $bad); throw 'Invalid plan accepted.' }
    catch { if ($_.Exception.Message -eq 'Invalid plan accepted.') { throw } }
}
"""
        powershell(script)

    def test_loadmaster_discovers_subservice_real_servers_and_checks_counts(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
function Invoke-LoadMasterAPI {
    param($LMHost, $LMPort, $IgnoreCertErrors, $ApiKey, $Credential, $Command, $Params)
    switch ($Command) {
        'stats' { return [pscustomobject]@{ Rs = @([pscustomobject]@{ VSIndex = 10; RSIndex = 7; Connections = 12 }) } }
        'getall' { return [pscustomobject]@{ hostname = 'fixture' } }
        'listvs' { return [pscustomobject]@{ VS = @([pscustomobject]@{ Index = 1; VSAddress = '192.0.2.1'; VSPort = 443 }) } }
        'showvs' {
            if ($Params.vs -eq '1') {
                return [pscustomobject]@{ Index = 1; Status = 'Up'; NumberOfRSs = 0; Rs = @()
                    SubVS = @([pscustomobject]@{ VSIndex = 10; NickName = 'backend' }) }
            }
            if ($Params.vs -eq '10') {
                $count = switch ($global:lmSubCase) { 'mismatch' { 2 } 'missing' { $null } default { 1 } }
                $nested = if ($global:lmSubCase -eq 'nested') { @([pscustomobject]@{ VSIndex = 99 }) } else { @() }
                return [pscustomobject]@{ Index = 10; Status = 'Up'; NumberOfRSs = $count; SubVS = $nested
                    Rs = @([pscustomobject]@{ VSIndex = 10; RsIndex = 7; Status = 'Disabled'; Addr = '192.0.2.7'; Port = 8080 }) }
            }
            throw 'Unexpected VS'
        }
    }
}
$password = New-Object System.Security.SecureString; $password.AppendChar('x')
$global:WhatsUpServerBaseURI = 'https://wug.invalid'
function Get-WUGAPIResponse { throw 'Incomplete inventory contacted WUG.' }
foreach ($global:lmSubCase in @('complete', 'mismatch', 'missing', 'nested')) {
    $plan = @(Invoke-Discovery -ProviderName LoadMaster -Target 'fixture.invalid' `
        -Credential @{ UserName = 'fixture'; Password = $password } -WarningAction SilentlyContinue)
    $appliance = @($plan | Where-Object { $_.UniqueKey -eq 'LM:fixture.invalid:443:active:health' })[0]
    $rs = @($plan | Where-Object { $_.UniqueKey -eq 'LM:fixture.invalid:443:active:rs:10:7' })
    if ($rs.Count -ne 1 -or $rs[0].AssignmentEnabled -ne $false -or
        $rs[0].Attributes['LoadMaster.ParentVSIndex'] -ne '10' -or
        $rs[0].MonitorParams.RestApiUrl -cne 'https://fixture.invalid:443/accessv2?cmd=showvs&vs=10') {
        throw 'SubVS real-server health inventory is missing or incorrect.'
    }
    $cmp = @($rs[0].MonitorParams.RestApiComparisonList | ConvertFrom-Json)[0]
    if ($cmp.JsonPathQuery -cne '$.Rs[?(@.VSIndex == 10 && @.RsIndex == 7)].Status') { throw 'Incorrect SubVS real-server selector.' }
    if (@($plan | Where-Object { $_.UniqueKey -eq 'LM:fixture.invalid:443:perf:rs:10:7:Connections' }).Count -ne 1) {
        throw 'SubVS real-server performance metric missing.'
    }
    $keys = ConvertFrom-Json -InputObject $appliance.HealthInventoryServiceKeys
    if ($rs[0].UniqueKey -notin $keys) { throw 'SubVS real server missing from reconciliation inventory.' }
    $issues = @(ConvertFrom-Json -InputObject $appliance.HealthInventoryIssues)
    if ($global:lmSubCase -in @('mismatch', 'missing')) {
        if (-not @($issues | Where-Object { $_.Kind -eq 'RealServerCount' -and $_.Identity -eq '10' }).Count) {
            throw 'SubVS real-server count problem was not reported.'
        }
    }
    elseif ($global:lmSubCase -eq 'nested') {
        if (-not @($issues | Where-Object { $_.Kind -eq 'SubVirtualServiceHierarchy' -and $_.Identity -eq '10' }).Count) {
            throw 'Unsupported nested SubVS was not reported.'
        }
    }
    elseif ($appliance.HealthInventoryIssueCount -ne 0) { throw 'Complete SubVS inventory reported an issue.' }
    if ($global:lmSubCase -ne 'complete') {
        try {
            Sync-LoadMasterHealthAssignments -Plan $plan -CredentialIdByScope @{ 'LM:fixture.invalid:443' = 1 } -Confirm:$false
            throw 'Incomplete SubVS inventory was reconciled.'
        }
        catch {
            if ($_.Exception.Message -notmatch 'inventory.*incomplete') { throw }
        }
    }
}
"""
        powershell(script)

    def test_loadmaster_scheduler_forwarding_and_failure(self):
        script = r"""
$env:PSModulePath = "$PSHOME\Modules"
$ErrorActionPreference = 'Stop'
$source = Join-Path (Get-Location) 'helpers\discovery'
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('wug-lm-task-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    Copy-Item (Join-Path $source 'Register-DiscoveryScheduledTask.ps1') $fixture
    Copy-Item (Join-Path $source 'Invoke-DiscoveryTask.ps1') $fixture
    @'
param([string[]]$Target, [string]$Action, [string]$AuthMethod, [int]$ApiPort,
      [int[]]$WUGRestCredentialId, [string]$OutputPath, [switch]$NonInteractive)
if ($Action -notin @('ReconcileHealth', 'PushToWUG') -or $AuthMethod -ne 'Password' -or $ApiPort -ne 8443 -or
    ($WUGRestCredentialId -join ',') -ne '101,102' -or -not $NonInteractive) { throw 'Incorrect forwarded arguments.' }
if ($Target[0] -eq 'fail.invalid') { throw 'Synthetic failure.' }
Set-Content -LiteralPath (Join-Path $OutputPath 'executed.txt') -Value (($Target -join ',') + '|' + $env:WUG_VAULT_SCOPE)
'@ | Set-Content -LiteralPath (Join-Path $fixture 'Setup-LoadMaster-Discovery.ps1') -Encoding UTF8
    function New-ScheduledTaskTrigger { [CmdletBinding()] param([switch]$Daily, [datetime]$At) 'trigger' }
    function New-ScheduledTaskAction { [CmdletBinding()] param($Execute, $Argument, $WorkingDirectory) $global:taskArgs = $Argument; 'action' }
    function New-ScheduledTaskPrincipal { [CmdletBinding()] param($UserId, $LogonType, $RunLevel) 'principal' }
    function New-ScheduledTaskSettingsSet { [CmdletBinding()] param([switch]$AllowStartIfOnBatteries, [switch]$DontStopIfGoingOnBatteries, [switch]$StartWhenAvailable, $ExecutionTimeLimit, $MultipleInstances) 'settings' }
    function Register-ScheduledTask { [CmdletBinding()] param($TaskName, $TaskPath, $Action, $Trigger, $Principal, $Settings, [switch]$Force) $global:registered++ }
    $scheduler = Join-Path $fixture 'Register-DiscoveryScheduledTask.ps1'
    $global:registered = 0
    $args = @{ Mode = 'Provider'; Provider = 'LoadMaster'; Target = @('first.invalid', 'second.invalid')
        Action = 'ReconcileHealth'; AuthMethod = 'Password'; LoadMasterApiPort = 8443
        WUGRestCredentialId = @(101, 102); OutputPath = $fixture; TaskName = 'LmTest'
        UseSystemVault = $true; SkipVaultPopulate = $true }
    & $scheduler @args
    if ($taskArgs -notmatch 'ApiPort=8443' -or $taskArgs -notmatch 'WUGRestCredentialId=101,102' -or
        $taskArgs -notmatch 'VaultScope LocalMachine') { throw 'Signed wrapper lost arguments.' }
    $argString = [regex]::Match($taskArgs, '-ScriptArgs "([^"]+)"').Groups[1].Value
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $fixture 'Invoke-DiscoveryTask.ps1') `
        -Script (Join-Path $fixture 'Setup-LoadMaster-Discovery.ps1') -ScriptArgs $argString `
        -LogDir (Join-Path $fixture 'logs') -TaskName 'Wrapped' -VaultScope LocalMachine | Out-Null
    if ($LASTEXITCODE -ne 0 -or (Get-Content (Join-Path $fixture 'executed.txt') -Raw).Trim() -ne 'first.invalid,second.invalid|LocalMachine') { throw 'Signed wrapper execution failed.' }
    & $scheduler @args -UseEncodedCommand
    $encoded = ($taskArgs -split '-EncodedCommand ')[1]
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand $encoded | Out-Null
    if ($LASTEXITCODE -ne 0 -or (Get-Content (Join-Path $fixture 'executed.txt') -Raw).Trim() -ne 'first.invalid,second.invalid|LocalMachine') { throw 'Encoded wrapper execution failed.' }
    $currentArgs = $args.Clone(); $currentArgs.Remove('UseSystemVault'); $currentArgs.Remove('SkipVaultPopulate')
    & $scheduler @currentArgs
    if ($taskArgs -notmatch 'VaultScope CurrentUser') { throw 'Current-user wrapper lost scope.' }
    & $scheduler @currentArgs -UseEncodedCommand
    $currentEncoded = ($taskArgs -split '-EncodedCommand ')[1]
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -EncodedCommand $currentEncoded | Out-Null
    if ($LASTEXITCODE -ne 0 -or (Get-Content (Join-Path $fixture 'executed.txt') -Raw).Trim() -ne 'first.invalid,second.invalid|CurrentUser') { throw 'Encoded current-user scope failed.' }
    $env:WUG_VAULT_SCOPE = 'CurrentUser'
    & $scheduler @args -RunNow
    if ($env:WUG_VAULT_SCOPE -ne 'CurrentUser' -or (Get-Content (Join-Path $fixture 'executed.txt') -Raw).Trim() -ne 'first.invalid,second.invalid|LocalMachine') { throw 'RunNow vault scope or arguments wrong.' }
    $pushArgs = $args.Clone(); $pushArgs.Action = 'PushToWUG'
    & $scheduler @pushArgs -RunNow
    if ($taskArgs -notmatch 'Action=PushToWUG' -or $taskArgs -notmatch 'WUGRestCredentialId=101,102' -or
        $env:WUG_VAULT_SCOPE -ne 'CurrentUser') { throw 'Scheduled LoadMaster push lost its IDs or vault scope.' }
    $before = $global:registered
    $bad = $args.Clone(); $bad.WUGRestCredentialId = @(101)
    try { & $scheduler @bad; throw 'Invalid configuration registered.' } catch { if ($_.Exception.Message -eq 'Invalid configuration registered.') { throw } }
    if ($global:registered -ne $before) { throw 'Invalid task was registered.' }
    $bad = $args.Clone(); $bad.Target = @('first.invalid'); $bad.Remove('WUGRestCredentialId')
    try { & $scheduler @bad; throw 'Missing credential ID was accepted.' }
    catch { if ($_.Exception.Message -notmatch 'one WUG REST credential ID per target') { throw } }
    if ($global:registered -ne $before) { throw 'Task without credential ID was registered.' }
    $bad = $args.Clone(); $bad.Target = @('fail.invalid', 'second.invalid')
    try { & $scheduler @bad -RunNow; throw 'RunNow swallowed failure.' } catch { if ($_.Exception.Message -eq 'RunNow swallowed failure.') { throw } }
    if ($env:WUG_VAULT_SCOPE -ne 'CurrentUser') { throw 'RunNow did not restore scope after failure.' }
    $badString = $argString.Replace('first.invalid', 'fail.invalid')
    & powershell.exe -NoProfile -ExecutionPolicy Bypass -File (Join-Path $fixture 'Invoke-DiscoveryTask.ps1') `
        -Script (Join-Path $fixture 'Setup-LoadMaster-Discovery.ps1') -ScriptArgs $badString `
        -LogDir (Join-Path $fixture 'logs') -TaskName 'Failure' -VaultScope LocalMachine | Out-Null
    if ($LASTEXITCODE -eq 0) { throw 'Wrapper swallowed failure.' }
}
finally { Remove-Item -LiteralPath $fixture -Recurse -Force }
"""
        powershell(script)

    def test_loadmaster_scheduled_reconciliation_dispatch(self):
        script = r"""
$env:PSModulePath = "$PSHOME\Modules"
Microsoft.PowerShell.Core\Import-Module Microsoft.PowerShell.Security
$ErrorActionPreference = 'Stop'
$root = Get-Location
$source = Join-Path $root 'helpers\discovery'
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('wug-lm-schedule-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    Copy-Item (Join-Path $source 'Setup-LoadMaster-Discovery.ps1') $fixture
    @'
function Resolve-DiscoveryCredential {
    param($Name, $CredType, $ProviderLabel, [switch]$NonInteractive, [switch]$AutoUse)
    if ($CredType -eq 'WUGServer') {
        return @{ Server = 'wug.invalid'; Port = 9644; Protocol = 'https'; Credential = [pscredential]::new('wug', (ConvertTo-SecureString 'x' -AsPlainText -Force)); IgnoreSSL = $true }
    }
    return [pscredential]::new('bal', (ConvertTo-SecureString 'x' -AsPlainText -Force))
}
function Invoke-Discovery {
    param($ProviderName, $Target, $ApiPort, $Credential)
    if ($global:emptyHost -eq $Target[0]) { return }
    if ($global:missingAppliance -eq $Target[0]) { return [pscustomobject]@{ ProviderName = 'LoadMaster'; Name = $Target[0]; ItemType = 'PerformanceMonitor'; UniqueKey = 'other' } }
    [pscustomobject]@{ ProviderName = 'LoadMaster'; Name = $Target[0]; ItemType = 'ActiveMonitor'; UniqueKey = "LM:$($Target[0]):${ApiPort}:active:health"
        HealthInventoryIssueCount = $(if ($global:incompleteHost -eq $Target[0]) { 1 } else { 0 })
        HealthInventoryIssues = $(if ($global:incompleteHost -eq $Target[0]) { '[{"Kind":"fixture"}]' } else { '[]' }) }
}
function Connect-WUGServer {
    param($serverUri, $Port, $Protocol, $Credential, [switch]$IgnoreSSLErrors, [switch]$DoNotSave)
    if ($serverUri -ne 'wug.invalid' -or $Port -ne 9644 -or -not $DoNotSave) { throw 'Incorrect vault connection.' }
    $global:connections++
}
function Sync-LoadMasterHealthAssignments {
    param($Plan, $CredentialIdByScope)
    if ($Plan.Count -ne 2 -or $CredentialIdByScope['LM:first.invalid:8443'] -ne 101 -or
        $CredentialIdByScope['LM:second.invalid:8443'] -ne 102) { throw 'Wrong reconciliation inputs.' }
    $global:syncs++
    if ($global:failSync) { throw 'Synthetic reconciliation failure.' }
    [pscustomobject]@{ Updated = 1; Unchanged = 0; OptedOut = 0; Planned = 0 }
}
'@ | Set-Content -LiteralPath (Join-Path $fixture 'DiscoveryHelpers.ps1') -Encoding UTF8
    @'
function Get-LoadMasterDevicePlan {
    param($Plan)
    [pscustomobject]@{ Identity = 'fixture'; DeviceType = 'VirtualService'; Address = '192.0.2.1'
        WUGName = 'fixture'; OwnershipMarker = 'fixture'; Items = @('synthetic-secret') }
}
'@ | Set-Content -LiteralPath (Join-Path $fixture 'DiscoveryProvider-LoadMaster.ps1') -Encoding UTF8
    function Import-Module { param($Name, [switch]$Force) }
    $setup = Join-Path $fixture 'Setup-LoadMaster-Discovery.ps1'
    $args = @{ Target = @('first.invalid', 'second.invalid'); ApiPort = 8443; AuthMethod = 'Password'
        Action = 'ReconcileHealth'; WUGRestCredentialId = @(101, 102); NonInteractive = $true; OutputPath = $fixture }
    $global:connections = 0; $global:syncs = 0
    $previewArgs = $args.Clone(); $previewArgs.Action = 'PlanWUGDevices'; $previewArgs.Remove('WUGRestCredentialId')
    $preview = @(& $setup @previewArgs)
    if ($preview.Count -ne 1 -or $preview[0].MonitorCount -ne 1 -or $preview[0].PSObject.Properties['Items'] -or
        $global:connections -ne 0 -or $global:syncs -ne 0) { throw 'Device-plan preview exposed parameters or contacted WUG.' }
    $global:incompleteHost = 'second.invalid'
    try { $null = & $setup @previewArgs; throw 'Incomplete preview succeeded.' }
    catch { if ($_.Exception.Message -eq 'Incomplete preview succeeded.') { throw } }
    $global:incompleteHost = $null
    $null = & $setup @args
    if ($global:connections -ne 1 -or $global:syncs -ne 1) { throw 'Reconciliation was not dispatched.' }
    foreach ($case in @('count', 'key', 'host', 'empty', 'appliance', 'duplicate', 'failure')) {
        $bad = $args.Clone()
        $global:emptyHost = $null; $global:missingAppliance = $null; $global:failSync = $false
        switch ($case) {
            'count' { $bad.WUGRestCredentialId = @(101) }
            'key' { $bad.AuthMethod = 'ApiKey' }
            'host' { $bad.WUGServer = 'other.invalid' }
            'empty' { $global:emptyHost = 'second.invalid' }
            'appliance' { $global:missingAppliance = 'second.invalid' }
            'duplicate' { $bad.Target = @('first.invalid', 'FIRST.invalid') }
            'failure' { $global:failSync = $true }
        }
        $before = $global:syncs
        $connectionsBefore = $global:connections
        try { $null = & $setup @bad; throw "Unsafe case succeeded: $case" }
        catch { if ($_.Exception.Message -like 'Unsafe case succeeded*') { throw } }
        if ($case -ne 'failure' -and $global:syncs -ne $before) { throw "Unsafe case reached reconciliation: $case" }
        if ($case -ne 'failure' -and $global:connections -ne $connectionsBefore) { throw "Unsafe case connected to WUG: $case" }
    }
}
finally { Remove-Item -LiteralPath $fixture -Recurse -Force }
"""
        powershell(script)

    def test_loadmaster_push_dispatch_refreshes_and_propagates_failures(self):
        script = r"""
$env:PSModulePath = "$PSHOME\Modules"
Microsoft.PowerShell.Core\Import-Module Microsoft.PowerShell.Security
$ErrorActionPreference = 'Stop'
$source = Join-Path (Get-Location) 'helpers\discovery'
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('wug-lm-push-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    $setup = Join-Path $fixture 'Setup-LoadMaster-Discovery.ps1'
    Copy-Item (Join-Path $source 'Setup-LoadMaster-Discovery.ps1') $setup
    @'
function Resolve-DiscoveryCredential {
    param($Name, $CredType, $ProviderLabel, [switch]$NonInteractive, [switch]$AutoUse)
    if ($CredType -eq 'WUGServer') {
        return @{ Server='wug.invalid'; Port=9644; Protocol='https'; Credential=[pscredential]::new('wug',(ConvertTo-SecureString 'x' -AsPlainText -Force)); IgnoreSSL=$true }
    }
    return [pscredential]::new('bal',(ConvertTo-SecureString 'x' -AsPlainText -Force))
}
function Invoke-Discovery {
    param($ProviderName, $Target, $ApiPort, $Credential)
    $global:discoveries++
    [pscustomobject]@{ ProviderName='LoadMaster'; Name=$Target[0]; ItemType='ActiveMonitor'; UniqueKey="LM:$($Target[0]):${ApiPort}:active:health"; HealthInventoryIssueCount=0; HealthInventoryIssues='[]'
        Attributes=@{ 'LoadMaster.DeviceType'='Appliance'; 'LoadMaster.ApiHost'=$Target[0]; 'LoadMaster.Hostname'=$Target[0] } }
}
function Connect-WUGServer { param($serverUri, $Port, $Protocol, $Credential, [switch]$IgnoreSSLErrors, [switch]$DoNotSave) }
function Sync-LoadMasterHealthAssignments {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param($Plan, $CredentialIdByScope)
    $global:syncs++
    if ($global:failSync) { throw 'Synthetic reconciliation failure.' }
}
'@ | Set-Content -LiteralPath (Join-Path $fixture 'DiscoveryHelpers.ps1') -Encoding UTF8
    @'
function Invoke-LoadMasterWUGProvision {
    [CmdletBinding(SupportsShouldProcess=$true)]
    param($Plan, $CredentialIdByScope, $RefreshPlan)
    if ($Plan.Count -ne 2 -or $CredentialIdByScope['LM:first.invalid:8443'] -ne 101 -or
        $CredentialIdByScope['LM:second.invalid:8443'] -ne 102 -or @(& $RefreshPlan).Count -ne 2) {
        throw 'Incorrect provisioning inputs.'
    }
    $global:provisions++
    if ($global:failProvision) { throw 'Synthetic provisioning failure.' }
    [pscustomobject]@{ DevicesCreated=2; AssignmentsCreated=2; Planned=$false }
}
function Assert-LoadMasterProvisionPlanUnchanged {
    param($OriginalPlan, $FreshPlan, $CredentialIdByScope)
    if ($OriginalPlan.Count -ne 2 -or $FreshPlan.Count -ne 2) { throw 'Incorrect refreshed plan.' }
    if ($global:changedPlan) { throw 'Synthetic plan change.' }
}
function Export-LoadMasterDashboardHtml {
    param($LMHost, $LMPort, $OutputPath, $IgnoreCertErrors, $Credential)
    if ($LMHost -ne 'first.invalid' -or -not $Credential) { throw 'Incorrect dashboard inputs.' }
    $global:dashboards++
}
'@ | Set-Content -LiteralPath (Join-Path $fixture 'DiscoveryProvider-LoadMaster.ps1') -Encoding UTF8
    function Import-Module { param($Name, [switch]$Force) }
    $args = @{ Target=@('first.invalid','second.invalid'); ApiPort=8443; AuthMethod='Password'
        Action='PushToWUG'; WUGRestCredentialId=@(101,102); NonInteractive=$true; OutputPath=$fixture }
    $global:discoveries=0; $global:provisions=0; $global:syncs=0; $global:dashboards=0
    $null = & $setup @args
    if ($global:discoveries -ne 6 -or $global:provisions -ne 1 -or $global:syncs -ne 1) {
        throw 'Push did not refresh, provision, and reconcile.'
    }
    $dashboardArgs = $args.Clone(); $dashboardArgs.Action = 'DashboardAndPush'
    $null = & $setup @dashboardArgs
    if ($global:discoveries -ne 12 -or $global:provisions -ne 2 -or $global:syncs -ne 2 -or $global:dashboards -ne 1) {
        throw 'DashboardAndPush did not provision, reconcile, and generate the dashboard.'
    }
    foreach ($case in @('failProvision','changedPlan','failSync')) {
        Set-Variable -Name $case -Scope Global -Value $true
        $before = $global:syncs
        try { $null = & $setup @args; throw "Unsafe case succeeded: $case" }
        catch { if ($_.Exception.Message -like 'Unsafe case succeeded*') { throw } }
        if ($case -ne 'failSync' -and $global:syncs -ne $before) { throw "Unsafe case reached reconciliation: $case" }
        if ($case -eq 'failSync' -and $global:syncs -ne ($before + 1)) { throw 'Reconciliation failure was not exercised.' }
        Set-Variable -Name $case -Scope Global -Value $false
    }
}
finally { Remove-Item -LiteralPath $fixture -Recurse -Force }
"""
        powershell(script)

    def test_connect_wug_can_skip_vault_persistence(self):
        script = r"""
$env:PSModulePath = "$PSHOME\Modules"
Import-Module Microsoft.PowerShell.Security
$ErrorActionPreference = 'Stop'
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('wug-no-save-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
$original = $env:LOCALAPPDATA
$listener = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback, 0)
try {
    $env:LOCALAPPDATA = $fixture
    $listener.Start()
    $port = $listener.LocalEndpoint.Port
    . (Join-Path (Get-Location) 'functions\Connect-WUGServer.ps1')
    function Invoke-RestMethod { param($Uri, $Method, $Headers, $Body) return @{ token_type = 'Bearer'; access_token = 'fixture'; refresh_token = 'fixture'; expires_in = 3600 } }
    $cred = [pscredential]::new('fixture', (ConvertTo-SecureString 'fixture' -AsPlainText -Force))
    Connect-WUGServer -serverUri '127.0.0.1' -Port $port -Protocol http -Credential $cred -DoNotSave
    if (Test-Path (Join-Path $fixture 'WhatsUpGoldPS\DiscoveryHelpers\Vault\WUG.Server.cred')) { throw 'DoNotSave persisted WUG credentials.' }
    Connect-WUGServer -serverUri '127.0.0.1' -Port $port -Protocol http -Credential $cred
    if (-not (Test-Path (Join-Path $fixture 'WhatsUpGoldPS\DiscoveryHelpers\Vault\WUG.Server.cred'))) { throw 'Default vault persistence changed.' }
}
finally {
    $listener.Stop()
    $env:LOCALAPPDATA = $original
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
"""
        powershell(script)

    def test_strict_rest_preflight_preserves_successful_push_flow(self):
        script = r"""
$ErrorActionPreference = 'Stop'
. (Join-Path (Get-Location) 'helpers\discovery\DiscoveryHelpers.ps1')
Register-DiscoveryProvider -Name F5 -DiscoverScript { param($ctx) }
function Get-WUGDevice { throw 'Unexpected device lookup' }
function Find-WUGDiscoveryDeviceMatch {
    param($Name, $Address, [switch]$Strict)
    if (-not $Strict) { throw 'Strict device preflight was not requested.' }
    if ($global:deviceExists) { return [pscustomobject]@{ Found = $true; LookupFailed = $false; Device = [pscustomobject]@{ id = 12 } } }
    return [pscustomobject]@{ Found = $false; LookupFailed = $false }
}
$bags = @{
    'MonRestApi:RestUrl' = 'https://fixture.invalid'; 'MonRestApi:HttpMethod' = 'GET'
    'MonRestApi:HttpTimeoutMs' = '10000'; 'MonRestApi:IgnoreCertErrors' = '0'
    'MonRestApi:UseAnonymousAccess' = '0'; 'MonRestApi:CustomHeader' = ''
    'MonRestApi:DownIfResponseCodeIsIn' = '[]'; 'MonRestApi:ComparisonList' = '[]'; 'Cred:Type' = '8192'
}
$global:fixtureMonitor = [pscustomobject]@{
    id = 14; monitorTypeInfo = [pscustomobject]@{ classId = 'f0610672-d515-4268-bd21-ac5ebb1476ff'; baseType = 'Active' }
    propertyBags = @($bags.GetEnumerator() | ForEach-Object { [pscustomobject]@{ name = $_.Key; value = $_.Value } })
}
function Get-WUGMonitorLibraryMap {
    param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames)
    if ($Type -eq 'performance') { return @{} }
    return @{ fixture = $global:fixtureMonitor }
}
function New-WUGDiscoveryCredential {
    [CmdletBinding(SupportsShouldProcess)]
    param($ProviderName, $CredentialName, $ApiToken, [switch]$LibraryOnly, $DeviceId)
    if ($DeviceId) { $global:assignedCredential = $true }
    return [pscustomobject]@{ CredentialId = 3 }
}
function Invoke-WUGDiscoverySync {
    [CmdletBinding(SupportsShouldProcess)]
    param($Plan, [switch]$LibraryOnly, [switch]$StrictLibrary, [switch]$AssignmentsOnly, $PollingIntervalSeconds, $PerfPollingIntervalMinutes)
    if ($AssignmentsOnly -and $Plan[0].DeviceId -notin @(12, 13)) { throw 'Monitor assigned to the wrong device.' }
    return [pscustomobject]@{ ActiveCreated = 0; PerfCreated = 0; Failed = 0; Assigned = 1; Skipped = 0; AttrsUpdated = 0 }
}
function Add-WUGDeviceTemplate {
    [CmdletBinding(SupportsShouldProcess)]
    param($displayName, $DeviceAddress, $Hostname, $NoDefaultActiveMonitor, $CredentialRestApi, $ActiveMonitors, $ActiveMonitorPollingIntervalSeconds)
    $global:createdDevice = $true
    return [pscustomobject]@{ resultId = 13 }
}
function Sync-WUGDiscoveryMonitorAssignments {
    param($DeviceId, $Type, $MonitorId, [switch]$VerifyOnly)
    if (-not $VerifyOnly -or $MonitorId[0] -ne 14) { throw 'Unexpected assignment verification.' }
    return [pscustomobject]@{ Failed = 0; Skipped = 1 }
}
$item = [pscustomobject]@{
    ProviderName = 'F5'; DeviceIP = '192.0.2.1'; DeviceId = 0; Name = 'fixture'
    ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'; MonitorParams = @{ RestApiUrl = 'https://fixture.invalid' }
}
foreach ($global:deviceExists in @($true, $false)) {
    $global:assignedCredential = $false
    $global:createdDevice = $false
    $result = Start-WUGDiscovery -ProviderName F5 -Target '192.0.2.1' -Credential @{ ApiToken = 'fixture' } -Plan $item -NonInteractive -Confirm:$false
    if (-not $result -or $result.TargetsProcessed -ne 1 -or -not $global:assignedCredential -or
        $global:createdDevice -eq $global:deviceExists) { throw 'Expected existing/new device push did not complete.' }
}
Remove-Variable -Name deviceExists,fixtureMonitor,assignedCredential,createdDevice -Scope Global
"""
        powershell(script)

    def test_existing_rest_monitor_mismatch_fails_before_wug_writes(self):
        script = r"""
$ErrorActionPreference = 'Stop'
. (Join-Path (Get-Location) 'helpers\discovery\DiscoveryHelpers.ps1')
Register-DiscoveryProvider -Name F5 -DiscoverScript { param($ctx) }
function Get-WUGDevice { throw 'Unexpected device lookup' }
function Find-WUGDiscoveryDeviceMatch {
    param($Name, $Address, [switch]$Strict)
    if (-not $Strict) { throw 'Strict device preflight was not requested.' }
    return [pscustomobject]@{ Found = $true; LookupFailed = $false; Device = [pscustomobject]@{ id = 12 } }
}
function Get-WUGMonitorLibraryMap {
    param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames)
    if (-not $AsObject -or -not $RejectDuplicateNames) { throw 'Strict library preflight was not requested.' }
    if ($Type -eq 'performance') { return @{} }
    return @{ fixture = [pscustomobject]@{
        monitorTypeInfo = [pscustomobject]@{ classId = 'wrong-class'; baseType = 'Active' }
        propertyBags = @()
    } }
}
function New-WUGDiscoveryCredential { throw 'Unexpected credential mutation' }
function Invoke-WUGDiscoverySync { throw 'Unexpected monitor mutation' }
$item = [pscustomobject]@{
    ProviderName = 'F5'; DeviceIP = 'host.example'; Name = 'fixture'
    ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'; MonitorParams = @{ RestApiUrl = 'https://fixture.invalid' }
}
try {
    Start-WUGDiscovery -ProviderName F5 -Target 'host.example' -Credential @{ ApiToken = 'fixture' } -Plan $item -NonInteractive -Confirm:$false
    throw 'Mismatched REST monitor unexpectedly accepted.'
}
catch {
    if ($_.Exception.Message -notmatch 'different REST monitor class') { throw }
}
"""
        powershell(script)

    def test_strict_rest_monitor_reuse_checks_class_and_all_properties(self):
        script = r"""
$ErrorActionPreference = 'Stop'
. (Join-Path (Get-Location) 'helpers\discovery\DiscoveryHelpers.ps1')
foreach ($type in @('ActiveMonitor', 'PerformanceMonitor')) {
    $item = [pscustomobject]@{
        Name = 'fixture'; ItemType = $type; MonitorType = 'RestApi'
        MonitorParams = @{ RestApiUrl = 'https://fixture.invalid'; RestApiIgnoreCertErrors = '1' }
    }
    if ($type -eq 'ActiveMonitor') {
        $classId = 'f0610672-d515-4268-bd21-ac5ebb1476ff'
        $expected = @{
            'MonRestApi:RestUrl' = 'https://fixture.invalid'; 'MonRestApi:HttpMethod' = 'GET'
            'MonRestApi:HttpTimeoutMs' = '10000'; 'MonRestApi:IgnoreCertErrors' = '1'
            'MonRestApi:UseAnonymousAccess' = '0'; 'MonRestApi:CustomHeader' = ''
            'MonRestApi:DownIfResponseCodeIsIn' = '[]'; 'MonRestApi:ComparisonList' = '[]'; 'Cred:Type' = '8192'
        }
    }
    else {
        $classId = '987bb6a4-70f4-4f46-97c6-1c9dd1766437'
        $item.MonitorParams.RestApiJsonPath = '$.value'
        $expected = @{
            'RdcRestApi:RestUrl' = 'https://fixture.invalid'; 'RdcRestApi:JsonPath' = '$.value'
            'RdcRestApi:HttpMethod' = 'GET'; 'RdcRestApi:HttpTimeoutMs' = '10000'
            'RdcRestApi:IgnoreCertErrors' = '1'; 'RdcRestApi:UseAnonymousAccess' = '1'
            'RdcRestApi:CustomHeader' = ''
        }
    }
    $base = if ($type -eq 'ActiveMonitor') { 'Active' } else { 'Performance' }
    $monitor = [pscustomobject]@{
        monitorTypeInfo = [pscustomobject]@{ classId = $classId; baseType = $base }
        propertyBags = @($expected.GetEnumerator() | ForEach-Object { [pscustomobject]@{ name = $_.Key; value = $_.Value } })
    }
    Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $monitor
    foreach ($case in @('wrong-class', 'wrong-base', 'missing', 'null', 'different', 'duplicate')) {
        $copy = [pscustomobject]@{
            monitorTypeInfo = [pscustomobject]@{ classId = $classId; baseType = $base }
            propertyBags = @($monitor.propertyBags | ForEach-Object { [pscustomobject]@{ name = $_.name; value = $_.value } })
        }
        $bagName = if ($type -eq 'ActiveMonitor') { 'MonRestApi:UseAnonymousAccess' } else { 'RdcRestApi:UseAnonymousAccess' }
        switch ($case) {
            'wrong-class' { $copy.monitorTypeInfo.classId = '00000000-0000-0000-0000-000000000000' }
            'wrong-base' { $copy.monitorTypeInfo.baseType = 'Other' }
            'missing' { $copy.propertyBags = @($copy.propertyBags | Where-Object { $_.name -ne $bagName }) }
            'null' { ($copy.propertyBags | Where-Object { $_.name -eq $bagName }).value = $null }
            'different' { ($copy.propertyBags | Where-Object { $_.name -eq $bagName }).value = 'unexpected' }
            'duplicate' { $copy.propertyBags += [pscustomobject]@{ name = $bagName; value = 'unexpected' } }
        }
        $failed = $false
        try { Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $copy } catch { $failed = $true }
        if (-not $failed) { throw "$type accepted $case monitor." }
    }
    if ($type -eq 'ActiveMonitor') {
        $item.MonitorParams.RestApiHttpMethod = 'POST'
        ($monitor.propertyBags | Where-Object { $_.name -eq 'MonRestApi:HttpMethod' }).value = 'POST'
        Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $monitor
        $item.MonitorParams.RestApiMethod = 'GET'
        $failed = $false
        try { Assert-WUGDiscoveryRestMonitor -Item $item -Monitor $monitor } catch { $failed = $true }
        if (-not $failed) { throw 'Conflicting REST method aliases were accepted.' }
    }
}
"""
        powershell(script)

    def test_strict_wug_library_rejects_incomplete_pages_and_invalid_monitors(self):
        script = r"""
$ErrorActionPreference = 'Stop'
. (Join-Path (Get-Location) 'helpers\discovery\DiscoveryHelpers.ps1')
$global:WhatsUpServerBaseURI = 'https://wug.invalid'
function Get-WUGAPIResponse {
    [CmdletBinding()]
    param($Uri, $Method)
    if ($Uri -notmatch 'type=active') { throw 'Unexpected monitor type' }
    switch ($global:libraryCase) {
        'null' { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = $null } } }
        'missing-name' { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @([pscustomobject]@{ id = '1' }) } } }
        'description-only' { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @([pscustomobject]@{ id = '1'; Description = 'test' }) } } }
        'missing-id' { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @([pscustomobject]@{ name = 'test' }) } } }
        'invalid-id' { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @([pscustomobject]@{ name = 'test'; id = 'invalid' }) } } }
        'truncated' { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @() }; paging = [pscustomobject]@{ totalPages = 2 } } }
        'duplicate' { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @(
            [pscustomobject]@{ name = 'test'; id = '1' }, [pscustomobject]@{ name = 'test'; id = '2' }
        ) } } }
        'unique' { return [pscustomobject]@{ data = [pscustomobject]@{ activeMonitors = @([pscustomobject]@{ name = 'test'; id = '1' }) } } }
    }
}
foreach ($global:libraryCase in @('null', 'missing-name', 'description-only', 'missing-id', 'invalid-id', 'truncated', 'duplicate')) {
    foreach ($objectMode in @($false, $true)) {
        $failed = $false
        try { $null = Get-WUGMonitorLibraryMap -Type active -AsObject:$objectMode -RejectDuplicateNames } catch { $failed = $true }
        if (-not $failed) { throw "Strict library accepted $global:libraryCase (AsObject=$objectMode)." }
    }
}
$global:libraryCase = 'unique'
$map = Get-WUGMonitorLibraryMap -Type active -AsObject -RejectDuplicateNames
if ($map.Count -ne 1 -or $map.test.id -ne '1') { throw 'Valid library result was not preserved.' }
Remove-Variable -Name libraryCase -Scope Global
"""
        powershell(script)

    def test_strict_wug_device_matching_and_push_preflight(self):
        script = r"""
$ErrorActionPreference = 'Stop'
. (Join-Path (Get-Location) 'helpers\discovery\DiscoveryHelpers.ps1')
$global:WhatsUpServerBaseURI = 'https://wug.invalid'
$global:matchCase = ''
function Get-WUGDevice { throw 'Strict lookup unexpectedly used Get-WUGDevice' }
function Get-WUGAPIResponse {
    [CmdletBinding()]
    param($Uri, $Method)
    if ($Method -ne 'GET') { throw 'Unexpected WUG mutation' }
    if ($global:matchCase -eq 'failure' -and $Uri -match 'search=host') { throw 'Synthetic search failure' }
    if ($global:matchCase -eq 'missing') { return [pscustomobject]@{ data = [pscustomobject]@{} } }
    if ($global:matchCase -eq 'error') { return [pscustomobject]@{ data = [pscustomobject]@{ devices = @(); errors = @('failure') } } }
    if ($global:matchCase -eq 'truncated') {
        return [pscustomobject]@{ data = [pscustomobject]@{ devices = @() }; paging = [pscustomobject]@{ totalPages = 2 } }
    }
    if ($global:matchCase -eq 'repeat') {
        return [pscustomobject]@{ data = [pscustomobject]@{ devices = @() }; paging = [pscustomobject]@{ nextPageId = 'same'; totalPages = 3 } }
    }
    if ($global:matchCase -eq 'empty') {
        return [pscustomobject]@{ data = [pscustomobject]@{ devices = @() }; paging = [pscustomobject]@{ totalPages = 1 } }
    }
    $device = [pscustomobject]@{ id = '1'; name = 'host.example'; hostName = 'host.example'; networkAddress = '192.0.2.1' }
    if ($global:matchCase -eq 'invalid') { $device.id = 'not-an-id' }
    if ($global:matchCase -eq 'ambiguous' -and $Uri -match 'pageId=next') {
        return [pscustomobject]@{
            data = [pscustomobject]@{ devices = @([pscustomobject]@{ id = '2'; name = 'host.example'; networkAddress = '192.0.2.2' }) }
            paging = [pscustomobject]@{ totalPages = 2 }
        }
    }
    if ($global:matchCase -eq 'ambiguous') {
        return [pscustomobject]@{ data = [pscustomobject]@{ devices = @($device) }; paging = [pscustomobject]@{ nextPageId = 'next'; totalPages = 2 } }
    }
    return [pscustomobject]@{ data = [pscustomobject]@{ devices = @($device) }; paging = [pscustomobject]@{ totalPages = 1 } }
}
foreach ($global:matchCase in @('ambiguous', 'failure', 'missing', 'error', 'truncated', 'repeat', 'invalid')) {
    $match = Find-WUGDiscoveryDeviceMatch -Name 'host.example' -Address '192.0.2.1' -Strict -WarningAction SilentlyContinue
    if (-not $match.LookupFailed -or $match.Found -or -not $match.Error) { throw "Strict lookup accepted $global:matchCase." }
}
$global:matchCase = 'unique'
$match = Find-WUGDiscoveryDeviceMatch -Name 'host.example' -Address '192.0.2.1' -Strict
if (-not $match.Found -or $match.LookupFailed -or $match.Device.id -ne '1') { throw 'Unique device was not matched.' }
$global:matchCase = 'empty'
$match = Find-WUGDiscoveryDeviceMatch -Name 'host.example' -Address '192.0.2.1' -Strict
if ($match.Found -or $match.LookupFailed) { throw 'Complete empty result was not treated as absent.' }
Register-DiscoveryProvider -Name F5 -DiscoverScript { param($ctx) }
function New-WUGDiscoveryCredential { throw 'Unexpected credential mutation' }
function Invoke-WUGDiscoverySync { throw 'Unexpected monitor mutation' }
$item = [pscustomobject]@{
    ProviderName = 'F5'; DeviceIP = 'host.example'; Name = 'test'
    ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'; MonitorParams = @{ RestApiUrl = 'https://fixture.invalid' }
}
$global:matchCase = 'ambiguous'
try {
    Start-WUGDiscovery -ProviderName F5 -Target 'host.example' -Credential @{ ApiToken = 'fixture' } -Plan $item -NonInteractive -Confirm:$false -WarningAction SilentlyContinue
    throw 'Ambiguous device push unexpectedly returned.'
}
catch {
    if ($_.Exception.Message -notmatch 'Device lookup failed') { throw }
}
Register-DiscoveryProvider -Name Fixture -DiscoverScript { param($ctx) }
$global:searchCount = 0
function Get-WUGAPIResponse {
    [CmdletBinding()]
    param($Uri, $Method)
    $global:searchCount++
    $devices = @(if ($global:searchCount -ne 1) {
        [pscustomobject]@{ id = '7'; networkAddress = '192.0.2.1' }
    })
    return [pscustomobject]@{ data = [pscustomobject]@{ devices = $devices } }
}
function New-WUGDiscoveryCredential {
    [CmdletBinding(SupportsShouldProcess)]
    param($ProviderName, $CredentialName, $ApiToken, [switch]$LibraryOnly)
    return [pscustomobject]@{ CredentialId = 3 }
}
function Invoke-WUGDiscoverySync {
    [CmdletBinding(SupportsShouldProcess)]
    param($Plan, [switch]$LibraryOnly, [switch]$StrictLibrary)
    return [pscustomobject]@{ Failed = 0 }
}
function Get-WUGMonitorLibraryMap {
    param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames)
    if ($Type -eq 'active') { return @{ test = [pscustomobject]@{ id = 4 } } }
    return @{}
}
function Add-WUGDeviceTemplate { throw 'Unexpected device creation' }
$item.DeviceIP = '192.0.2.1'
try {
    Start-WUGDiscovery -ProviderName Fixture -Target '192.0.2.1' -Credential @{ ApiToken = 'fixture' } -Plan $item -NonInteractive -Confirm:$false
    throw 'Device appeared after preflight but push continued.'
}
catch {
    if ($_.Exception.Message -notmatch 'appeared after preflight') { throw }
}
if ($global:searchCount -ne 2) { throw 'Device was not rechecked before creation.' }
Remove-Variable -Name matchCase -Scope Global
Remove-Variable -Name searchCount -Scope Global
"""
        powershell(script)

    def test_loadmaster_api_rejects_empty_or_nonobject_responses(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
function Invoke-RestMethod {
    param($Uri, $Method, $Body, $ContentType, $ErrorAction)
    switch ($global:lmResponse) {
        'null' { return $null }
        'array' { return '[1,2]' }
        'single' { return '[{"code":200}]' }
        'empty' { return '[]' }
        'number' { return '42' }
        'object' { return '{"code":200,"Memory":{"MBused":42}}' }
    }
}
foreach ($global:lmResponse in @('null', 'array', 'single', 'empty', 'number')) {
    try {
        Invoke-LoadMasterAPI -LMHost 'offline.invalid' -Command 'stats' -IgnoreCertErrors $false
        throw "Unexpectedly accepted $global:lmResponse response."
    }
    catch {
        if ($_.Exception.Message -notmatch 'returned an empty or non-object response') { throw }
    }
}
$global:lmResponse = 'object'
if ((Invoke-LoadMasterAPI -LMHost 'offline.invalid' -Command 'stats' -IgnoreCertErrors $false).Memory.MBused -ne 42) {
    throw 'Valid response was not preserved.'
}
Remove-Variable -Name lmResponse -Scope Global
"""
        powershell(script)

    def test_loadmaster_rejects_ambiguous_subservices_and_real_server_metrics(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
function Invoke-LoadMasterAPI {
    param($LMHost, $LMPort, $IgnoreCertErrors, $ApiKey, $Credential, $Command, $Params)
    switch ($Command) {
        'stats' { return [pscustomobject]@{
            Memory = [pscustomobject]@{ MBused = 42 }
            Vs = @(0, 10, 11, 12, 1 | ForEach-Object { [pscustomobject]@{ Index = $_; Connections = 1 } })
            Rs = @(
                [pscustomobject]@{ VSIndex = 1; RSIndex = 5; Connections = 1 },
                [pscustomobject]@{ VSIndex = 1; RSIndex = 6; Connections = 1 },
                [pscustomobject]@{ VSIndex = 1; RSIndex = 8; Connections = 1 },
                [pscustomobject]@{ VSIndex = 2; RSIndex = 7; Connections = 1 }
            )
        } }
        'getall' { return [pscustomobject]@{ hostname = 'offline' } }
        'listvs' { return [pscustomobject]@{ VS = @(1, 2, 3 | ForEach-Object {
            [pscustomobject]@{ Index = $_; VSAddress = "192.0.2.$_"; VSPort = 443 }
        }) } }
        'showvs' {
            switch ([string]$Params.vs) {
                '1' { return [pscustomobject]@{ Index = 1; Status = 'Up'; SubVS = @(
                    [pscustomobject]@{ VSIndex = 10 }, [pscustomobject]@{ VSIndex = 11 },
                    [pscustomobject]@{ VSIndex = 11 }, [pscustomobject]@{ VSIndex = 12 }
                ); Rs = @(
                    [pscustomobject]@{ VSIndex = 1; RsIndex = 5; Status = 'Up'; Addr = '192.0.2.5'; Port = 443 },
                    [pscustomobject]@{ VSIndex = 1; RsIndex = 6; Status = 'Up'; Addr = '192.0.2.6'; Port = 443 },
                    [pscustomobject]@{ VSIndex = '1'; RsIndex = '6'; Status = 'Up'; Addr = '192.0.2.60'; Port = 443 },
                    [pscustomobject]@{ VSIndex = 2; RsIndex = 7; Status = 'Up'; Addr = '192.0.2.7'; Port = 443 },
                    [pscustomobject]@{ RsIndex = 8; Status = 'Up'; Addr = '192.0.2.8'; Port = 443 }
                ) } }
                '2' { return [pscustomobject]@{ Index = 2; Status = 'Up'; SubVS = @(
                    [pscustomobject]@{ VSIndex = 10 }, [pscustomobject]@{ Index = 0 }
                ); Rs = @() } }
                '3' { return [pscustomobject]@{ Index = 3; Status = 'Up'; SubVS = @([pscustomobject]@{ VSIndex = 1 }); Rs = @() } }
                default { return [pscustomobject]@{ Index = [int]$Params.vs; Status = 'Up'; Rs = @() } }
            }
        }
        default { throw "Unexpected command: $Command" }
    }
}
$plan = @(Invoke-Discovery -ProviderName LoadMaster -Target 'offline.invalid' -Credential @{ ApiKey = 'synthetic-key' } -IgnoreCertErrors $false -WarningAction SilentlyContinue)
$sub = @($plan | Where-Object { $_.Attributes['LoadMaster.DeviceType'] -eq 'SubVirtualService' })
if (@($sub | Where-Object { $_.Attributes['LoadMaster.VSIndex'] -notin @('0', '12') }).Count -or
    @($sub | Where-Object { $_.Attributes['LoadMaster.VSIndex'] -eq '12' -and $_.ItemType -eq 'ActiveMonitor' }).Count -ne 1 -or
    @($sub | Where-Object { $_.Attributes['LoadMaster.VSIndex'] -eq '0' -and $_.ItemType -eq 'PerformanceMonitor' }).Count -ne 1) {
    throw 'Ambiguous or top-level-colliding SubVS identity produced a monitor, or the unique SubVS was lost.'
}
$rs = @($plan | Where-Object { $_.Attributes['LoadMaster.DeviceType'] -eq 'RealServer' })
if (@($rs | Where-Object { $_.Attributes['LoadMaster.RSIndex'] -ne '5' }).Count -or
    @($rs | Where-Object { $_.Attributes['LoadMaster.RSIndex'] -eq '5' -and $_.ItemType -eq 'PerformanceMonitor' }).Count -ne 1 -or
    @($rs | Where-Object { $_.Attributes['LoadMaster.RSIndex'] -eq '5' -and $_.ItemType -eq 'ActiveMonitor' }).Count -ne 1) {
    throw 'Invalid or ambiguous real-server identity produced a monitor, or the unique RS was lost.'
}
"""
        powershell(script)

    def test_shared_loadmaster_push_paths_fail_before_wug_operations(self):
        script = r"""
$ErrorActionPreference = 'Stop'
. (Join-Path (Get-Location) 'helpers\discovery\DiscoveryHelpers.ps1')
function Get-WUGDevice { throw 'Unexpected WUG operation' }
function Add-WUGActiveMonitor { throw 'Unexpected WUG operation' }
function Get-WUGAPIResponse { throw 'Unexpected WUG operation' }
function Get-WUGMonitorLibraryMap { throw 'Unexpected WUG library lookup' }
$safe = [pscustomobject]@{
    ProviderName = 'F5'; Name = 'safe'; ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'
    MonitorParams = @{}; DeviceIP = 'offline.invalid'; Attributes = @{}
}
$loadmaster = [pscustomobject]@{
    ProviderName = 'LoadMaster'; Name = 'blocked'; ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'
    MonitorParams = @{ RestApiUrl = 'https://offline.invalid/?apikey=synthetic-secret' }
    DeviceIP = 'offline.invalid'; Attributes = @{ 'LoadMaster.ApiHost' = 'offline.invalid' }
}
foreach ($mode in @('default', 'library', 'assignments', 'pipeline')) {
    try {
        switch ($mode) {
            'default' { Invoke-WUGDiscoverySync -Plan @($safe, $loadmaster) -Confirm:$false }
            'library' { Invoke-WUGDiscoverySync -Plan $loadmaster -LibraryOnly -Confirm:$false }
            'assignments' { Invoke-WUGDiscoverySync -Plan $loadmaster -AssignmentsOnly -Confirm:$false }
            'pipeline' { @($safe, $loadmaster) | Invoke-WUGDiscoverySync -Confirm:$false }
        }
        throw 'LoadMaster synchronization unexpectedly returned'
    }
    catch {
        if ($_.Exception.Message -notmatch 'LoadMaster WUG push is unavailable' -or
            $_.Exception.Message -match 'synthetic-secret') { throw }
    }
}
$unlabeled = [pscustomobject]@{
    Name = 'blocked'; ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'
    MonitorParams = @{}; Attributes = @{ 'LoadMaster.ApiHost' = 'offline.invalid' }
}
try {
    Invoke-WUGDiscoverySync -Plan $unlabeled -LibraryOnly -Confirm:$false
    throw 'Unlabeled LoadMaster synchronization unexpectedly returned'
}
catch {
    if ($_.Exception.Message -notmatch 'LoadMaster WUG push is unavailable') { throw }
}
foreach ($provider in @('LoadMaster', 'F5')) {
    try {
        Start-WUGDiscovery -ProviderName $provider -Target 'offline.invalid' -Plan $loadmaster -NonInteractive -Confirm:$false
        throw 'LoadMaster orchestration unexpectedly returned'
    }
    catch {
        if ($_.Exception.Message -notmatch 'LoadMaster WUG push is unavailable') { throw }
    }
}
"""
        powershell(script)

    def test_loadmaster_monitor_names_distinguish_hosts_ports_and_service_ids(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
function Invoke-LoadMasterAPI {
    param($LMHost, $LMPort, $IgnoreCertErrors, $ApiKey, $Credential, $Command, $Params)
    switch ($Command) {
        'stats' { return [pscustomobject]@{
            Memory = [pscustomobject]@{ MBused = 42 }
            Vs = @([pscustomobject]@{ Index = 1; Connections = 1 }, [pscustomobject]@{ Index = 2; Connections = 2 })
            Rs = @([pscustomobject]@{ VSIndex = 1; RSIndex = 1; Connections = 1 }, [pscustomobject]@{ VSIndex = 2; RSIndex = 1; Connections = 2 })
        } }
        'getall' { return [pscustomobject]@{ hostname = 'shared-name' } }
        'listvs' { return [pscustomobject]@{ VS = @(
            [pscustomobject]@{ Index = 1; NickName = 'shared-vs'; Status = 'Up'; VSAddress = '192.0.2.1'; VSPort = 443 },
            [pscustomobject]@{ Index = 2; NickName = 'shared-vs'; Status = 'Up'; VSAddress = '192.0.2.1'; VSPort = 443 }
        ) } }
        'showvs' { return [pscustomobject]@{ Index = [int]$Params.vs; Status = 'Up'; Rs = @(
            [pscustomobject]@{ VSIndex = [int]$Params.vs; RsIndex = 1; Status = 'Up'; Addr = '192.0.2.2'; Port = 443 }
        ) } }
        default { throw "Unexpected command: $Command" }
    }
}
$credential = @{ ApiKey = 'synthetic-key' }
$first = @(Invoke-Discovery -ProviderName LoadMaster -Target 'one.invalid','two.invalid' -ApiPort 443 -Credential $credential -IgnoreCertErrors $false)
$second = @(Invoke-Discovery -ProviderName LoadMaster -Target 'one.invalid' -ApiPort 8443 -Credential $credential -IgnoreCertErrors $false)
if ($first.Count -eq 0 -or $second.Count -eq 0) { throw 'Fixture did not produce monitor plans.' }
foreach ($property in @('Name', 'UniqueKey')) {
    $duplicates = @(@($first + $second) | Group-Object -Property ItemType,$property | Where-Object { $_.Count -gt 1 })
    if ($duplicates.Count) { throw "Different hosts, ports, or service identities share $property." }
}
"""
        powershell(script)

    def test_loadmaster_metric_selectors_survive_reordering_and_reject_duplicates(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
$global:lmStats = [pscustomobject]@{
    Network = [pscustomobject]@{ Interface = @(
        [pscustomobject]@{ Name = "eth'0\test"; Bytes = 11 },
        [pscustomobject]@{ Name = 'eth1'; Bytes = 12 }
    ) }
    DiskUsage = [pscustomobject]@{ partition = @(
        [pscustomobject]@{ name = 'root'; Used = 21 },
        [pscustomobject]@{ name = 'tmp'; Used = 22 }
    ) }
    Vs = @([pscustomobject]@{ Index = 1; Connections = 31 }, [pscustomobject]@{ Index = '2'; Connections = 32 })
    Rs = @(
        [pscustomobject]@{ VSIndex = 1; RSIndex = 5; Connections = 41 },
        [pscustomobject]@{ VSIndex = '2'; RSIndex = '5'; Connections = 42 }
    )
}
function Invoke-LoadMasterAPI {
    param($LMHost, $LMPort, $IgnoreCertErrors, $ApiKey, $Credential, $Command, $Params)
    switch ($Command) {
        'stats' { return $global:lmStats }
        'getall' { return [pscustomobject]@{ hostname = 'offline' } }
        'listvs' { return [pscustomobject]@{ VS = @(
            [pscustomobject]@{ Index = 1; VSAddress = '192.0.2.1'; VSPort = 443 },
            [pscustomobject]@{ Index = 2; VSAddress = '192.0.2.2'; VSPort = 443 }
        ) } }
        'showvs' { return [pscustomobject]@{ Rs = @(
            [pscustomobject]@{ VSIndex = $Params.vs; RsIndex = 5; Addr = '192.0.2.3'; Port = 443 }
        ) } }
        default { throw "Unexpected mock command: $Command" }
    }
}
function Get-FixturePlan {
    @(Invoke-Discovery -ProviderName LoadMaster -Target 'offline.invalid' -Credential @{ ApiKey = 'synthetic-key' } -IgnoreCertErrors $false |
        Where-Object { $_.ItemType -eq 'PerformanceMonitor' })
}
$first = @(Get-FixturePlan)
if ($first.Count -ne 8) { throw "Expected eight fixture metrics, got $($first.Count)." }
$paths = @{}
foreach ($item in $first) { $paths[$item.Name] = $item.MonitorParams.RestApiJsonPath }
if ($paths['LM VS Connections [offline.invalid:443 VS 1]'] -cne '$.Vs[?(@.Index == 1)].Connections') { throw 'Incorrect numeric VS selector.' }
if ($paths['LM VS Connections [offline.invalid:443 VS 2]'] -cne "$.Vs[?(@.Index == '2')].Connections") { throw 'Incorrect string VS selector.' }
if ($paths['LM RS Connections [offline.invalid:443 VS 1 RS 5]'] -cne '$.Rs[?(@.VSIndex == 1 && @.RSIndex == 5)].Connections') { throw 'Incorrect compound RS selector.' }
$expectedInterface = '$.Network.Interface[?(@.Name == ' + "'" + "eth\'0\\test" + "'" + ')].Bytes'
if ($paths["LM Net eth'0\test Bytes [offline.invalid:443]"] -cne $expectedInterface) { throw 'Incorrect escaped interface selector.' }
foreach ($array in @($global:lmStats.Network.Interface, $global:lmStats.DiskUsage.partition, $global:lmStats.Vs, $global:lmStats.Rs)) {
    [array]::Reverse($array)
}
$second = @(Get-FixturePlan)
if ($second.Count -ne $first.Count) { throw 'Reordering changed the metric count.' }
foreach ($item in $second) {
    if (-not $paths.ContainsKey($item.Name) -or $paths[$item.Name] -cne $item.MonitorParams.RestApiJsonPath) {
        throw "Metric selector changed after reordering: $($item.Name)"
    }
}
$global:lmStats.Network.Interface += [pscustomobject]@{ Name = 'eth1'; Bytes = 99 }
$global:lmStats.Network.Interface += [pscustomobject]@{ Bytes = 99 }
$global:lmStats.DiskUsage.partition += [pscustomobject]@{ name = 'tmp'; Used = 99 }
$global:lmStats.Vs += [pscustomobject]@{ Index = 1; Connections = 99 }
$global:lmStats.Vs += [pscustomobject]@{ Index = '1:2'; Connections = 99 }
$global:lmStats.Rs += [pscustomobject]@{ VSIndex = 1; RSIndex = 5; Connections = 99 }
$global:lmStats.Rs += [pscustomobject]@{ VSIndex = 1; Connections = 99 }
$third = @(Get-FixturePlan)
if ($third.Count -ne 4 -or @($third | Where-Object { $_.Name -match 'eth1|Disk tmp|VS 1' }).Count) {
    throw 'Ambiguous identities produced performance monitors.'
}
Remove-Variable -Name lmStats -Scope Global
"""
        powershell(script)

    def test_loadmaster_parses_case_distinct_json_and_discovers_real_servers(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
function Invoke-RestMethod {
    param($Uri, $Method, $Body, $ContentType, $ErrorAction)
    $cmd = ($Body | ConvertFrom-Json).cmd
    switch ($cmd) {
        'stats' { return '{"code":200,"Memory":{"MBused":42,"Status":"Up","status":"OK"},"Vs":[{"Index":1,"Connections":3}],"Rs":[{"VSIndex":1,"RSIndex":5,"Connections":6}]}' }
        'getall' { return [pscustomobject]@{ code = 200; hostname = 'offline' } }
        'listvs' { return [pscustomobject]@{ code = 200; VS = @([pscustomobject]@{ Index = 1; VSAddress = '192.0.2.1'; VSPort = 443 }) } }
        'showvs' { return '{"code":200,"Status":"Up","status":"OK","Rs":[{"VSIndex":1,"RsIndex":5,"Addr":"192.0.2.2","Port":443}]}' }
        'invalid' { return '{not-json' }
        default { throw "Unexpected mock command: $cmd" }
    }
}
$plan = @(Invoke-Discovery -ProviderName LoadMaster -Target 'offline.invalid' -Credential @{ ApiKey = 'synthetic-key' } -IgnoreCertErrors $false)
$memory = @($plan | Where-Object { $_.ItemType -eq 'PerformanceMonitor' -and $_.MonitorParams.RestApiJsonPath -eq '$.Memory.MBused' })
$rs = @($plan | Where-Object { $_.ItemType -eq 'PerformanceMonitor' -and $_.Attributes['LoadMaster.DeviceType'] -eq 'RealServer' })
if ($memory.Count -ne 1 -or $rs.Count -ne 1 -or $rs[0].Attributes['LoadMaster.RSIndex'] -ne '5') {
    throw 'Case-distinct JSON did not produce the expected appliance and real-server metrics.'
}
try {
    $null = Invoke-LoadMasterAPI -LMHost 'offline.invalid' -Command invalid -ApiKey 'synthetic-key' -IgnoreCertErrors $false
    throw 'Invalid JSON unexpectedly succeeded.'
}
catch {
    if ($_.Exception.Message -notmatch 'invalid or unsupported JSON') { throw }
}
"""
        powershell(script)

    def test_loadmaster_restores_certificate_callback_on_success_and_failure(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
$original = [Net.ServicePointManager]::ServerCertificateValidationCallback
$baseline = [Net.Security.RemoteCertificateValidationCallback]{ $false }
[Net.ServicePointManager]::ServerCertificateValidationCallback = $baseline
function Invoke-RestMethod {
    param($Uri, $Method, $Body, $ContentType, $ErrorAction)
    if ([Net.ServicePointManager]::ServerCertificateValidationCallback -eq $baseline) {
        throw 'Expected temporary certificate bypass.'
    }
    if ($global:lmRequestFails) { throw 'Synthetic request failure.' }
    return [pscustomobject]@{ code = 200 }
}
try {
    foreach ($global:lmRequestFails in @($false, $true)) {
        try {
            $null = Invoke-LoadMasterAPI -LMHost 'offline.invalid' -Command stats -ApiKey 'synthetic-key' -IgnoreCertErrors $true -WarningAction SilentlyContinue
            if ($global:lmRequestFails) { throw 'Expected request failure.' }
        }
        catch {
            if (-not $global:lmRequestFails -or $_.Exception.Message -ne 'Synthetic request failure.') { throw }
        }
        if ([Net.ServicePointManager]::ServerCertificateValidationCallback -ne $baseline) {
            throw 'Certificate callback was not restored.'
        }
    }
}
finally {
    [Net.ServicePointManager]::ServerCertificateValidationCallback = $original
    Remove-Variable -Name lmRequestFails -Scope Global -ErrorAction SilentlyContinue
}
"""
        powershell(script)

    def test_loadmaster_multi_host_uses_each_hosts_vault_credential(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('wug-loadmaster-credentials-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    Copy-Item -LiteralPath (Join-Path (Get-Location) 'helpers\discovery\Setup-LoadMaster-Discovery.ps1') -Destination $fixture
    @'
function Resolve-DiscoveryCredential {
    param($Name, $CredType, $ProviderLabel, $NonInteractive, $AutoUse)
    if ($global:lmMissing -and $Name -like '*second.invalid*') { return $null }
    if ($CredType -eq 'PSCredential') {
        $password = New-Object System.Security.SecureString
        $password.AppendChar('x')
        return [pscredential]::new($Name, $password)
    }
    return $Name
}
function Invoke-Discovery {
    param($ProviderName, $Target, $ApiPort, $Credential)
    $global:lmCalls++
    $expected = "LoadMaster.$($Target[0])"
    if ($Credential.ApiKey) {
        if ($Credential.ApiKey -ne "$expected.ApiKey") { throw 'Wrong host API key.' }
    }
    elseif ($Credential.UserName -ne "$expected.Credential") { throw 'Wrong host credential.' }
    if ($global:lmNoData -and $Target[0] -eq 'second.invalid') { return }
    [pscustomobject]@{
        Name = if ($global:lmDuplicate) { 'test' } else { "test-$($Target[0])" }
        ItemType = 'ActiveMonitor'; MonitorParams = @{}
        Attributes = @{ 'LoadMaster.DeviceType' = 'Appliance'; 'LoadMaster.ApiHost' = $Target[0]; 'LoadMaster.Hostname' = $Target[0] }
    }
}
function Export-DiscoveryRunnerPlan {
    param($Plan, $Path)
    $global:lmExported = @($Plan).Count
}
'@ | Set-Content -LiteralPath (Join-Path $fixture 'DiscoveryHelpers.ps1') -Encoding UTF8
    '' | Set-Content -LiteralPath (Join-Path $fixture 'DiscoveryProvider-LoadMaster.ps1') -Encoding UTF8
    foreach ($method in @('ApiKey', 'Password')) {
        $global:lmCalls = 0
        $global:lmExported = 0
        $global:lmMissing = $false
        $global:lmNoData = $false
        $global:lmDuplicate = $false
        & (Join-Path $fixture 'Setup-LoadMaster-Discovery.ps1') -Target 'first.invalid','second.invalid' -AuthMethod $method -Action None -NonInteractive -OutputPath $fixture -PlanOutputPath (Join-Path $fixture 'plan.clixml')
        if ($global:lmCalls -ne 2) { throw "Expected two discovery calls for $method." }
        if ($global:lmExported -ne 2) { throw "Single-item plans were not preserved for $method." }
        $global:lmCalls = 0
        $global:lmMissing = $true
        try {
            & (Join-Path $fixture 'Setup-LoadMaster-Discovery.ps1') -Target 'first.invalid','second.invalid' -AuthMethod $method -Action None -NonInteractive -OutputPath $fixture
            throw 'Missing credential unexpectedly succeeded.'
        }
        catch {
            if ($_.Exception.Message -notmatch 'No LoadMaster credential available for second.invalid') { throw }
        }
        if ($global:lmCalls -ne 0) { throw 'Discovery started before all credentials were resolved.' }
        $global:lmMissing = $false
        $global:lmNoData = $true
        $global:lmExported = 0
        try {
            & (Join-Path $fixture 'Setup-LoadMaster-Discovery.ps1') -Target 'first.invalid','second.invalid' -AuthMethod $method -Action None -NonInteractive -OutputPath $fixture -PlanOutputPath (Join-Path $fixture 'plan.clixml')
            throw 'Partial discovery unexpectedly succeeded.'
        }
        catch {
            if ($_.Exception.Message -notmatch 'No items discovered for second.invalid') { throw }
        }
        if ($global:lmExported -ne 0) { throw 'Partial multi-host plan was exported.' }
        $global:lmNoData = $false
        $global:lmDuplicate = $true
        try {
            & (Join-Path $fixture 'Setup-LoadMaster-Discovery.ps1') -Target 'first.invalid','second.invalid' -AuthMethod $method -Action None -NonInteractive -OutputPath $fixture -PlanOutputPath (Join-Path $fixture 'plan.clixml')
            throw 'Duplicate monitor names unexpectedly succeeded.'
        }
        catch {
            if ($_.Exception.Message -notmatch 'duplicate monitor names') { throw }
        }
        if ($global:lmExported -ne 0) { throw 'A plan with duplicate monitor names was exported.' }
    }
}
finally {
    Remove-Variable -Name lmCalls,lmMissing,lmNoData,lmDuplicate,lmExported -Scope Global -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
"""
        powershell(script)

    def test_loadmaster_required_api_failures_do_not_publish_partial_results(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
function Invoke-LoadMasterAPI {
    param($LMHost, $LMPort, $IgnoreCertErrors, $ApiKey, $Credential, $Command, $Params)
    if ($Command -eq $global:lmFailCommand) { throw "Synthetic $Command failure." }
    switch ($Command) {
        'stats' { return [pscustomobject]@{ Memory = [pscustomobject]@{ MBused = 42 } } }
        'getall' { return [pscustomobject]@{ hostname = 'offline' } }
        'get' { return [pscustomobject]@{ hostname = 'offline'; version = '1' } }
        'listvs' { return [pscustomobject]@{ VS = @([pscustomobject]@{ Index = 1; Status = 'Up' }) } }
        'showvs' { return [pscustomobject]@{ Rs = @() } }
        default { throw "Unexpected command: $Command" }
    }
}
function Export-DynamicDashboardHtml {
    param($Data, $ReportTitle, $OutputPath, $StatusField)
    $global:lmDashboardPublished = $true
}
foreach ($global:lmFailCommand in @('stats', 'listvs', 'showvs')) {
    $warnings = @()
    $plan = @(Invoke-Discovery -ProviderName LoadMaster -Target 'offline.invalid' -Credential @{ ApiKey = 'synthetic-key' } -IgnoreCertErrors $false -WarningVariable warnings -WarningAction SilentlyContinue)
    if ($plan.Count -ne 0 -or -not @($warnings | Where-Object { "$_" -match "Synthetic $global:lmFailCommand failure" }).Count) {
        throw "Failure of $global:lmFailCommand produced a partial plan or no diagnostic."
    }
    $global:lmDashboardPublished = $false
    try {
        Export-LoadMasterDashboardHtml -LMHost 'offline.invalid' -ApiKey 'synthetic-key' -OutputPath 'unused.html' -IgnoreCertErrors $false
        throw 'Dashboard unexpectedly succeeded.'
    }
    catch {
        if ($_.Exception.Message -notmatch "Synthetic $global:lmFailCommand failure") { throw }
    }
    if ($global:lmDashboardPublished) { throw 'Partial dashboard was published.' }
}
Remove-Variable -Name lmFailCommand,lmDashboardPublished -Scope Global -ErrorAction SilentlyContinue
"""
        powershell(script)

    def test_loadmaster_managed_health_reconciliation_preflights_before_updates(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
$global:WhatsUpServerBaseURI = 'https://wug.invalid:9644'
$scope = 'LM:fixture.invalid:443'
$appliance = [pscustomobject]@{
    ProviderName = 'LoadMaster'; ItemType = 'ActiveMonitor'; UniqueKey = "$scope`:active:health"
    HealthInventoryIssueCount = 0; HealthInventoryIssues = '[]'; HealthInventoryObservedAtUtc = [DateTime]::UtcNow.ToString('o')
}
$item = [pscustomobject]@{
    ProviderName = 'LoadMaster'; ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'
    UniqueKey = "$scope`:active:vs:1"; Name = 'fixture'
    AssignmentEnabled = $false; ObservedHealthStatus = 'Disabled'
    MonitorParams = @{ RestApiUseAnonymous = '0'; RestApiUrl = 'https://fixture.invalid:443/accessv2?cmd=showvs&vs=1' }
}
$item | Add-Member -NotePropertyName AssignmentComment -NotePropertyValue (Get-LoadMasterHealthAssignmentMarker -UniqueKey $item.UniqueKey)
$appliance | Add-Member -NotePropertyName HealthInventoryServiceKeys -NotePropertyValue (ConvertTo-Json -InputObject @($item.UniqueKey) -Compress)
$global:assignment = [pscustomobject]@{
    device = [pscustomobject]@{ id = '3' }; id = '7'; type = 'active'; monitorTypeId = '9'
    monitorTypeName = 'fixture'; monitorTypeClassId = 'f0610672-d515-4268-bd21-ac5ebb1476ff'
    enabled = $true; active = [pscustomobject]@{ comment = $item.AssignmentComment }
}
$global:case = 'normal'; $global:updates = 0; $global:reads = 0
function Get-WUGMonitorLibraryMap {
    param($Type, [switch]$AsObject, [switch]$RejectDuplicateNames)
    if (-not $AsObject -or -not $RejectDuplicateNames) { throw 'Library lookup was not strict.' }
    return @{ fixture = [pscustomobject]@{ id = '9'; name = 'fixture' } }
}
function Assert-WUGDiscoveryRestMonitor { param($Item, $Monitor) }
function Get-WUGAPIResponse {
    param($Uri, $Method, $Body, $MaxRetries)
    if ($Uri -match '/monitors/-/assignments/-') {
        if ($global:case -eq 'pages' -and $Uri -notmatch 'pageId=next') {
            return [pscustomobject]@{ data = @(); paging = [pscustomobject]@{ pageId = ''; size = 0; nextPageId = 'next' } }
        }
        if ($global:case -eq 'badpaging') { return [pscustomobject]@{ data = @(); paging = [pscustomobject]@{ size = 1 } } }
        $data = @(if ($global:case -eq 'missing') { @() }
            elseif ($global:case -eq 'duplicate') { @($global:assignment, $global:assignment) }
            else { @($global:assignment) })
        return [pscustomobject]@{ data = $data; paging = [pscustomobject]@{ pageId = ''; size = $data.Count } }
    }
    if ($Uri -match '/devices/3/credentials/-') {
        $id = if ($global:case -eq 'credential') { '99' } else { '42' }
        return [pscustomobject]@{ data = @([pscustomobject]@{ id = $id }) }
    }
    if ($Uri -notmatch '/devices/3/monitors/7') { throw "Unexpected URI $Uri" }
    if ($Method -eq 'GET') {
        $global:reads++
        if ($global:case -eq 'race' -and $global:reads -gt 1) {
            $global:assignment.active.comment = Get-LoadMasterHealthAssignmentMarker -UniqueKey $item.UniqueKey -OptOut
        }
        return [pscustomobject]@{ data = $global:assignment }
    }
    if ($Method -ne 'PUT') { throw 'Unexpected operation.' }
    $global:updates++
    $update = ConvertFrom-Json -InputObject $Body
    if (@($update.PSObject.Properties).Count -ne 1 -or $update.enabled -isnot [bool]) { throw 'Wrong update shape.' }
    if ($global:case -eq 'failedcount') { return [pscustomobject]@{ data = [pscustomobject]@{ success = $true; successful = 0 } } }
    if ($global:case -ne 'dropped') { $global:assignment.enabled = $update.enabled }
    return [pscustomobject]@{ data = [pscustomobject]@{ success = $true } }
}
$result = Sync-LoadMasterHealthAssignments -Plan @($appliance, $item) -CredentialIdByScope @{ $scope = 42 } -Confirm:$false
if ($result.Updated -ne 1 -or $global:updates -ne 1 -or $global:assignment.enabled) { throw 'Managed assignment was not disabled.' }
$global:assignment.enabled = $true
$global:assignment.active.comment = Get-LoadMasterHealthAssignmentMarker -UniqueKey $item.UniqueKey -OptOut
$result = Sync-LoadMasterHealthAssignments -Plan @($appliance, $item) -CredentialIdByScope @{ $scope = 42 } -Confirm:$false
if ($result.OptedOut -ne 1 -or $global:updates -ne 1 -or -not $global:assignment.enabled) { throw 'Opt-out was ignored.' }
$global:assignment.active.comment = $item.AssignmentComment
$preview = Sync-LoadMasterHealthAssignments -Plan @($appliance, $item) -CredentialIdByScope @{ $scope = 42 } -WhatIf
if ($global:updates -ne 1 -or $preview.Updated -ne 0 -or -not $global:assignment.enabled) { throw 'WhatIf changed WUG.' }
foreach ($global:case in @('missing', 'duplicate', 'credential', 'race', 'stale', 'incomplete', 'wrong-url', 'wrong-state', 'missing-item', 'badpaging')) {
    $global:reads = 0; $global:assignment.active.comment = $item.AssignmentComment
    $appliance.HealthInventoryIssueCount = if ($global:case -eq 'incomplete') { 1 } else { 0 }
    $appliance.HealthInventoryObservedAtUtc = if ($global:case -eq 'stale') { [DateTime]::UtcNow.AddMinutes(-10).ToString('o') } else { [DateTime]::UtcNow.ToString('o') }
    $item.MonitorParams.RestApiUrl = if ($global:case -eq 'wrong-url') { 'https://other.invalid:443/accessv2?cmd=showvs&vs=1' } else { 'https://fixture.invalid:443/accessv2?cmd=showvs&vs=1' }
    $item.ObservedHealthStatus = if ($global:case -eq 'wrong-state') { 'Up' } else { 'Disabled' }
    $appliance.HealthInventoryServiceKeys = if ($global:case -eq 'missing-item') { ConvertTo-Json -InputObject @($item.UniqueKey, "$scope`:active:vs:2") -Compress } else { ConvertTo-Json -InputObject @($item.UniqueKey) -Compress }
    try {
        $null = Sync-LoadMasterHealthAssignments -Plan @($appliance, $item) -CredentialIdByScope @{ $scope = 42 } -Confirm:$false
        throw "Accepted unsafe reconciliation: $global:case"
    }
    catch {
        if ($_.Exception.Message -like 'Accepted unsafe reconciliation*') { throw }
    }
    if ($global:updates -ne 1) { throw "Unsafe reconciliation wrote to WUG: $global:case" }
}
$global:case = 'pages'; $global:reads = 0; $global:assignment.enabled = $false
$global:assignment.active.comment = $item.AssignmentComment
$appliance.HealthInventoryObservedAtUtc = [DateTime]::UtcNow.ToString('o')
$result = Sync-LoadMasterHealthAssignments -Plan @($appliance, $item) -CredentialIdByScope @{ $scope = 42 } -Confirm:$false
if ($result.Unchanged -ne 1 -or $global:updates -ne 1) { throw 'Paged assignment lookup failed.' }
$global:reads = 0; $appliance.HealthInventoryIssueCount = 0
$item.ObservedHealthStatus = 'Disabled'
$appliance.HealthInventoryServiceKeys = ConvertTo-Json -InputObject @($item.UniqueKey) -Compress
$global:assignment.enabled = $true; $global:assignment.active.comment = $item.AssignmentComment; $appliance.HealthInventoryObservedAtUtc = [DateTime]::UtcNow.ToString('o')
foreach ($global:case in @('dropped', 'failedcount')) {
    try {
        $null = Sync-LoadMasterHealthAssignments -Plan @($appliance, $item) -CredentialIdByScope @{ $scope = 42 } -Confirm:$false
        throw 'Accepted an unconfirmed enablement update.'
    }
    catch { if ($_.Exception.Message -like 'Accepted an unconfirmed*') { throw } }
}
"""
        powershell(script)

    def test_loadmaster_assignment_ownership_and_opt_out(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
$global:WhatsUpServerBaseURI = 'https://wug.invalid:9644'
$key = 'LM:fixture.invalid:443:active:vs:1'
$item = [pscustomobject]@{
    UniqueKey = $key; Name = 'fixture'; ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'
}
$managed = Get-LoadMasterHealthAssignmentMarker -UniqueKey $key
$optedOut = Get-LoadMasterHealthAssignmentMarker -UniqueKey $key -OptOut
if ($managed -eq $optedOut -or $managed.Length -gt 128 -or
    $managed -ne (Get-LoadMasterHealthAssignmentMarker -UniqueKey 'LM:FIXTURE.INVALID:443:active:vs:1') -or
    $managed -eq (Get-LoadMasterHealthAssignmentMarker -UniqueKey 'LM:fixture.invalid:443:active:vs:2')) {
    throw 'Ownership markers are not stable, bounded, and identity-specific.'
}
$global:assignment = [pscustomobject]@{
    id = '7'; type = 'active'; monitorTypeId = '9'; monitorTypeName = 'fixture'; enabled = $true
    monitorTypeClassId = 'f0610672-d515-4268-bd21-ac5ebb1476ff'
    active = [pscustomobject]@{ comment = $managed; pollingIntervalSeconds = 300 }
}
$global:updates = 0
function Get-WUGAPIResponse {
    param($Uri, $Method, $Body, $MaxRetries)
    if ($Uri -notmatch '/devices/3/monitors/7') { throw 'Wrong assignment targeted.' }
    if ($Method -eq 'GET') { return [pscustomobject]@{ data = $global:assignment } }
    if ($Method -ne 'PUT') { throw 'Unexpected operation.' }
    $global:updates++
    $update = ConvertFrom-Json -InputObject $Body
    if (@($update.PSObject.Properties).Count -ne 1 -or
        @($update.active.PSObject.Properties).Count -ne 1 -or
        -not $update.active.PSObject.Properties['comment']) { throw 'Unexpected assignment update shape.' }
    if ($global:putCase -eq 'error') { return [pscustomobject]@{ data = [pscustomobject]@{ success = $false } } }
    if ($global:putCase -eq 'dropped') { return [pscustomobject]@{ data = [pscustomobject]@{ success = $true } } }
    $global:assignment.active.comment = $update.active.comment
    return [pscustomobject]@{ data = [pscustomobject]@{ success = $true } }
}
$result = Set-LoadMasterHealthAssignmentOptOut -DeviceId 3 -AssignmentId 7 -PlanItem $item -OptOut $true -Confirm:$false
if (-not $result.OptOut -or -not $result.Changed -or $assignment.active.comment -cne $optedOut -or -not $assignment.enabled) {
    throw 'Opt-out did not persist safely.'
}
$null = Set-LoadMasterHealthAssignmentOptOut -DeviceId 3 -AssignmentId 7 -PlanItem $item -OptOut $true -Confirm:$false
if ($global:updates -ne 1) { throw 'Idempotent opt-out performed an unnecessary update.' }
$null = Set-LoadMasterHealthAssignmentOptOut -DeviceId 3 -AssignmentId 7 -PlanItem $item -OptOut $false -Confirm:$false
if ($assignment.active.comment -cne $managed -or $global:updates -ne 2) { throw 'Opt-in failed.' }
$preview = Set-LoadMasterHealthAssignmentOptOut -DeviceId 3 -AssignmentId 7 -PlanItem $item -OptOut $true -WhatIf
if ($assignment.active.comment -cne $managed -or $global:updates -ne 2 -or $preview.OptOut -or $preview.Changed) { throw 'WhatIf changed or misreported WUG state.' }
foreach ($invalid in @('unmanaged', 'wrong-class', 'wrong-id', 'wrong-monitor-id', 'missing-enabled')) {
    $global:assignment.active.comment = if ($invalid -eq 'unmanaged') { '' } else { $managed }
    $global:assignment.monitorTypeClassId = if ($invalid -eq 'wrong-class') { 'other' } else { 'f0610672-d515-4268-bd21-ac5ebb1476ff' }
    $global:assignment.id = if ($invalid -eq 'wrong-id') { '8' } else { '7' }
    $global:assignment.monitorTypeId = if ($invalid -eq 'wrong-monitor-id') { '0' } else { '9' }
    $global:assignment.enabled = if ($invalid -eq 'missing-enabled') { $null } else { $true }
    try {
        $null = Set-LoadMasterHealthAssignmentOptOut -DeviceId 3 -AssignmentId 7 -PlanItem $item -OptOut $true -Confirm:$false
        throw "Accepted unsafe assignment: $invalid"
    }
    catch {
        if ($_.Exception.Message -like 'Accepted unsafe assignment*') { throw }
    }
}
if ($global:updates -ne 2) { throw 'Invalid assignment was modified.' }
$global:assignment.id = '7'; $global:assignment.monitorTypeId = '9'
$global:assignment.enabled = $true; $global:assignment.active.comment = $managed
foreach ($global:putCase in @('error', 'dropped')) {
    try {
        $null = Set-LoadMasterHealthAssignmentOptOut -DeviceId 3 -AssignmentId 7 -PlanItem $item -OptOut $true -Confirm:$false
        throw "Accepted an unconfirmed update: $global:putCase"
    }
    catch {
        if ($_.Exception.Message -like 'Accepted an unconfirmed update*') { throw }
    }
}
Remove-Variable -Name putCase -Scope Global
"""
        powershell(script)

    def test_loadmaster_health_inventory_issues_survive_exports(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
function Invoke-LoadMasterAPI {
    param($LMHost, $LMPort, $IgnoreCertErrors, $ApiKey, $Credential, $Command, $Params)
    switch ($Command) {
        'stats' { return [pscustomobject]@{} }
        'getall' { return [pscustomobject]@{ hostname = 'fixture' } }
        'listvs' {
            if ($global:lmIssueCase -eq 'missing-list') { return [pscustomobject]@{ code = 200 } }
            if ($global:lmIssueCase -eq 'empty') { return [pscustomobject]@{ VS = @() } }
            if ($global:lmIssueCase -eq 'missing-details') {
                return [pscustomobject]@{ VS = @([pscustomobject]@{ Index = 1; Status = 'Up' }) }
            }
            return [pscustomobject]@{ VS = @(
                [pscustomobject]@{ Index = 1; Status = 'Up' },
                [pscustomobject]@{ Index = 2; Status = 'Up' },
                [pscustomobject]@{ Index = 2; Status = 'Up' },
                [pscustomobject]@{ Status = 'Up' }
            ) }
        }
        'showvs' {
            if ($global:lmIssueCase -eq 'missing-details') { return [pscustomobject]@{ Status = 'Up' } }
            return [pscustomobject]@{
                Index = 1; Status = 'Maintenance'; NumberOfRSs = 3
                SubVS = @([pscustomobject]@{ VSIndex = 5 }, [pscustomobject]@{ VSIndex = 5 })
                Rs = @(
                    [pscustomobject]@{ VSIndex = 1; RsIndex = 1; Status = 'Unknown' },
                    [pscustomobject]@{ VSIndex = 1; RsIndex = 2; Status = 'Up' }
                )
            }
        }
    }
}
foreach ($global:lmIssueCase in @('missing-list', 'partial', 'missing-details', 'empty')) {
    $plan = @(Invoke-Discovery -ProviderName LoadMaster -Target 'fixture.invalid' -Credential @{ ApiKey = 'fixture' } -WarningAction SilentlyContinue)
    $appliance = @($plan | Where-Object { $_.UniqueKey -match ':active:health$' })[0]
    if (-not $appliance -or -not $appliance.PSObject.Properties['HealthInventoryIssueCount']) { throw 'Inventory diagnostics were not attached to the appliance.' }
    if ($global:lmIssueCase -eq 'empty') {
        if ($appliance.HealthInventoryIssueCount -ne 0 -or $appliance.HealthInventoryIssues -cne '[]') { throw 'An empty VS list was reported as missing.' }
        continue
    }
    if ($appliance.HealthInventoryIssueCount -lt 1) { throw 'Inventory issues were not attached to the appliance.' }
    $issues = ConvertFrom-Json -InputObject $appliance.HealthInventoryIssues
    if (@($issues).Count -ne $appliance.HealthInventoryIssueCount) { throw 'Inventory issue count differs from details.' }
    if ($global:lmIssueCase -eq 'missing-list' -and @($issues | Where-Object { $_.Kind -eq 'VirtualServiceList' }).Count -ne 1) {
        throw 'Missing VS list was not reported.'
    }
    if ($global:lmIssueCase -eq 'partial') {
        foreach ($kind in @('VirtualServiceIdentity', 'VirtualServiceStatus', 'SubVirtualServiceIdentity', 'RealServerStatus', 'RealServerCount')) {
            if (-not @($issues | Where-Object { $_.Kind -eq $kind }).Count) { throw "Missing inventory issue: $kind" }
        }
    }
    if ($global:lmIssueCase -eq 'missing-details') {
        foreach ($kind in @('VirtualServiceIdentity', 'RealServerCount')) {
            if (-not @($issues | Where-Object { $_.Kind -eq $kind }).Count) { throw "Missing inventory issue: $kind" }
        }
    }
    $export = @($appliance | Export-DiscoveryPlan -Format Object)[0]
    if ($export.HealthInventoryIssueCount -ne $appliance.HealthInventoryIssueCount -or
        $export.HealthInventoryIssues -cne $appliance.HealthInventoryIssues) { throw 'Object export lost inventory issues.' }
    $csv = ($appliance | Export-DiscoveryPlan -Format CSV) | ConvertFrom-Csv
    if ($csv.HealthInventoryIssues -cne $appliance.HealthInventoryIssues) { throw 'CSV export lost inventory issues.' }
    $json = ($appliance | Export-DiscoveryPlan -Format JSON) | ConvertFrom-Json
    if ($json.HealthInventoryIssueCount -ne $appliance.HealthInventoryIssueCount -or
        $json.HealthInventoryIssues -cne $appliance.HealthInventoryIssues) { throw 'JSON export lost inventory issues.' }
    $path = Join-Path ([IO.Path]::GetTempPath()) ('wug-lm-inventory-' + [guid]::NewGuid().ToString('N') + '.clixml')
    try {
        Export-DiscoveryRunnerPlan -Plan @($appliance) -Path $path
        $saved = @(Import-Clixml -LiteralPath $path)[0]
        if ($saved.HealthInventoryIssueCount -ne $appliance.HealthInventoryIssueCount -or
            $saved.HealthInventoryIssues -cne $appliance.HealthInventoryIssues) { throw 'Runner export lost inventory issues.' }
    }
    finally { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path } }
}
Remove-Variable -Name lmIssueCase -Scope Global
"""
        powershell(script)

    def test_loadmaster_down_only_health_plans_use_stable_rest_selectors(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
function Invoke-LoadMasterAPI {
    param($LMHost, $LMPort, $IgnoreCertErrors, $ApiKey, $Credential, $Command, $Params)
    switch ($Command) {
        'stats' { return [pscustomobject]@{ Memory = [pscustomobject]@{ MBused = 42 } } }
        'getall' { return [pscustomobject]@{ hostname = 'offline' } }
        'listvs' { return [pscustomobject]@{ VS = @(
            [pscustomobject]@{ Index = 1; Status = 'Up'; VSAddress = '192.0.2.1'; VSPort = 443 },
            [pscustomobject]@{ Index = 2; Status = 'Disabled'; VSAddress = '192.0.2.2'; VSPort = 443 },
            [pscustomobject]@{ Index = 3; Status = 'Down'; VSAddress = '192.0.2.3'; VSPort = 443 },
            [pscustomobject]@{ Index = 4; Status = 'Unchecked'; VSAddress = '192.0.2.4'; VSPort = 443 },
            [pscustomobject]@{ Index = 5; Status = 'Up'; VSAddress = '192.0.2.5'; VSPort = 443 },
            [pscustomobject]@{ Index = '5'; Status = 'Up'; VSAddress = '192.0.2.6'; VSPort = 443 }
        ) } }
        'showvs' {
            if ($Params.vs -eq '1') {
                return [pscustomobject]@{ Status = 'Up'; SubVS = @(
                    [pscustomobject]@{ VSIndex = 10; Status = 'Up' },
                    [pscustomobject]@{ VSIndex = 11; Status = 'Disabled' }
                ); Rs = @(
                    [pscustomobject]@{ VSIndex = 1; RsIndex = 0; Status = 'Up'; Addr = '192.0.2.12'; Port = 443 },
                    [pscustomobject]@{ VSIndex = 1; RsIndex = 5; Status = 'Up'; Addr = '192.0.2.5'; Port = 443 },
                    [pscustomobject]@{ VSIndex = 1; RsIndex = 6; Status = 'Down'; Addr = '192.0.2.6'; Port = 443 },
                    [pscustomobject]@{ VSIndex = 1; RsIndex = 7; Status = $(if ($global:lmTransition) { 'Up' } else { 'Disabled' }); Addr = '192.0.2.7'; Port = 443 },
                    [pscustomobject]@{ VSIndex = 1; RsIndex = 8; Status = $(if ($global:lmTransition) { 'Down' } else { 'Unchecked' }); Addr = '192.0.2.8'; Port = 443 },
                    [pscustomobject]@{ VSIndex = 1; RsIndex = 9; Addr = '192.0.2.9'; Port = 443 },
                    [pscustomobject]@{ VSIndex = 1; RsIndex = 10; Status = 'Up'; Addr = '192.0.2.10'; Port = 443 },
                    [pscustomobject]@{ VSIndex = 1; RsIndex = '10'; Status = 'Up'; Addr = '192.0.2.11'; Port = 443 }
                ) }
            }
            $status = switch ($Params.vs) { '2' { if ($global:lmTransition) { 'Up' } else { 'Disabled' } } '3' { 'Down' } '4' { 'Unchecked' } '10' { 'Up' } '11' { if ($global:lmTransition) { 'Down' } else { 'Disabled' } } }
            return [pscustomobject]@{ Status = $status; Rs = @() }
        }
        default { throw "Unexpected command: $Command" }
    }
}
$password = New-Object System.Security.SecureString
$password.AppendChar('x')
$plan = @(Invoke-Discovery -ProviderName LoadMaster -Target 'offline.invalid' -Credential @{ UserName = 'fixture'; Password = $password } -IgnoreCertErrors $false -WarningAction SilentlyContinue)
$active = @($plan | Where-Object { $_.ItemType -eq 'ActiveMonitor' -and $_.Attributes['LoadMaster.DeviceType'] -ne 'Appliance' })
if ($active.Count -ne 11) { throw "Expected eleven VS, SubVS and RS health items, got $($active.Count)." }
foreach ($item in $active) {
    $comparison = @($item.MonitorParams.RestApiComparisonList | ConvertFrom-Json)
    if ($item.MonitorType -ne 'RestApi' -or $item.MonitorParams.RestApiUseAnonymous -ne '0' -or
        $comparison.Count -ne 1 -or $comparison[0].AttributeType -ne 1 -or $comparison[0].ComparisonType -ne 2 -or
        $comparison[0].CompareValue -cne 'Down') { throw "Invalid Down-only REST condition: $($item.UniqueKey)" }
    if ($item.Attributes['LoadMaster.DeviceType'] -in @('VirtualService', 'SubVirtualService') -and $comparison[0].JsonPathQuery -cne "['Status']") {
        throw 'Virtual-service status query is incorrect.'
    }
    if ($item.Attributes['LoadMaster.DeviceType'] -eq 'RealServer') {
        $expected = '$.Rs[?(@.VSIndex == 1 && @.RsIndex == ' + $item.Attributes['LoadMaster.RSIndex'] + ')].Status'
        if ($comparison[0].JsonPathQuery -cne $expected) { throw 'Real-server identity query is incorrect.' }
    }
    $status = if ($item.Attributes['LoadMaster.DeviceType'] -eq 'RealServer') {
        $item.Attributes['LoadMaster.RSStatus']
    } else { $item.Attributes['LoadMaster.VSStatus'] }
    if (-not $item.PSObject.Properties['AssignmentEnabled'] -or $item.AssignmentEnabled -isnot [bool] -or
        $item.AssignmentEnabled -ne ($status -in @('Up', 'Down')) -or $item.ObservedHealthStatus -ne $status) {
        throw "Health assignment intent was not preserved for $($item.UniqueKey)."
    }
    if ($item.AssignmentComment -cne (Get-LoadMasterHealthAssignmentMarker -UniqueKey $item.UniqueKey)) {
        throw "Health ownership marker is missing for $($item.UniqueKey)."
    }
}
if (@($active | Where-Object { $_.UniqueKey -match ':vs:5$|:rs:1:(9|10)$' }).Count) {
    throw 'Unknown or ambiguous identity produced a health monitor.'
}
$disabled = @($active | Where-Object { $_.AssignmentEnabled -eq $false })
if ($disabled.Count -ne 5) { throw 'Disabled and Unchecked health assignments were not retained as disabled.' }
$appliance = @($plan | Where-Object { $_.UniqueKey -match ':active:health$' })[0]
$serviceKeys = ConvertFrom-Json -InputObject $appliance.HealthInventoryServiceKeys
if (@($serviceKeys).Count -ne $active.Count) { throw 'Inventory does not retain every health identity.' }
foreach ($healthItem in $active) {
    if ($healthItem.UniqueKey -notin $serviceKeys) { throw 'Inventory lost a health identity.' }
}
$global:lmTransition = $true
$newPlan = @(Invoke-Discovery -ProviderName LoadMaster -Target 'offline.invalid' -Credential @{ UserName = 'fixture'; Password = $password } -IgnoreCertErrors $false -WarningAction SilentlyContinue)
foreach ($suffix in @(':active:vs:2$', ':active:subvs:11$', ':active:rs:1:7$', ':active:rs:1:8$')) {
    $original = @($active | Where-Object { $_.UniqueKey -match $suffix })[0]
    $updated = @($newPlan | Where-Object { $_.UniqueKey -eq $original.UniqueKey })[0]
    if (-not $updated -or $updated.Name -ne $original.Name -or $updated.AssignmentComment -cne $original.AssignmentComment -or $updated.AssignmentEnabled -ne $true -or
        $updated.ObservedHealthStatus -notin @('Up', 'Down')) {
        throw "Health transition changed identity or failed to update assignment intent: $suffix"
    }
}
$row = @($disabled[0] | Export-DiscoveryPlan -Format Object -IncludeParams)[0]
if ($row.AssignmentEnabled -isnot [bool] -or $row.AssignmentEnabled -ne $false -or
    $row.ObservedHealthStatus -notin @('Disabled', 'Unchecked') -or $row.AssignmentComment -cne $disabled[0].AssignmentComment) { throw 'Object export lost health assignment intent.' }
$json = $disabled[0] | Export-DiscoveryPlan -Format JSON -IncludeParams | ConvertFrom-Json
if ($json.AssignmentEnabled -ne $false -or $json.ObservedHealthStatus -ne $row.ObservedHealthStatus) {
    throw 'JSON export lost health assignment intent.'
}
$csv = ($disabled[0] | Export-DiscoveryPlan -Format CSV -IncludeParams) | ConvertFrom-Csv
if ($csv.AssignmentEnabled -ne 'False' -or $csv.ObservedHealthStatus -ne $row.ObservedHealthStatus) {
    throw 'CSV export lost health assignment intent.'
}
$path = Join-Path ([IO.Path]::GetTempPath()) ('wug-lm-health-' + [guid]::NewGuid().ToString('N') + '.clixml')
try {
    Export-DiscoveryRunnerPlan -Plan @($disabled[0]) -Path $path
    $saved = @(Import-Clixml -LiteralPath $path)[0]
    if ($saved.AssignmentEnabled -isnot [bool] -or $saved.AssignmentEnabled -ne $false -or $saved.AssignmentComment -cne $row.AssignmentComment -or
        $saved.ObservedHealthStatus -ne $row.ObservedHealthStatus) { throw 'Runner export lost health assignment intent.' }
    Export-DiscoveryRunnerPlan -Plan @($appliance) -Path $path
    $savedAppliance = @(Import-Clixml -LiteralPath $path)[0]
    if ($savedAppliance.HealthInventoryServiceKeys -cne $appliance.HealthInventoryServiceKeys -or
        $savedAppliance.HealthInventoryObservedAtUtc -cne $appliance.HealthInventoryObservedAtUtc) { throw 'Runner export lost health inventory provenance.' }
}
finally { if (Test-Path -LiteralPath $path) { Remove-Item -LiteralPath $path } }
Remove-Variable -Name lmTransition -Scope Global
"""
        powershell(script)

    def test_loadmaster_performance_items_have_device_identity(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
function Invoke-LoadMasterAPI {
    param($LMHost, $LMPort, $IgnoreCertErrors, $ApiKey, $Credential, $Command, $Params)
    switch ($Command) {
        'stats' {
            return [pscustomobject]@{
                Memory = [pscustomobject]@{ MBused = 42 }
                Vs = @([pscustomobject]@{ Index = 1; Connections = 3 }, [pscustomobject]@{ Index = 2; Connections = 4 })
                Rs = @([pscustomobject]@{ VSIndex = 1; RSIndex = 5; Connections = 6 })
            }
        }
        'getall' { return [pscustomobject]@{ hostname = 'offline' } }
        'listvs' { return [pscustomobject]@{ VS = @([pscustomobject]@{ Index = 1; VSAddress = '192.0.2.1'; VSPort = 443 }) } }
        'showvs' {
            return [pscustomobject]@{
                SubVS = @([pscustomobject]@{ VSIndex = 2 })
                Rs = @([pscustomobject]@{ VSIndex = 1; RsIndex = 5; Addr = '192.0.2.2'; Port = 443 })
            }
        }
        default { throw "Unexpected mock command: $Command" }
    }
}
$plan = @(Invoke-Discovery -ProviderName LoadMaster -Target 'offline.invalid' -Credential @{ ApiKey = 'synthetic-key' } -IgnoreCertErrors $false)
$expected = @{
    Appliance = @{ 'LoadMaster.Hostname' = 'offline' }
    VirtualService = @{ 'LoadMaster.VSIndex' = '1'; 'LoadMaster.VSAddress' = '192.0.2.1' }
    SubVirtualService = @{ 'LoadMaster.VSIndex' = '2'; 'LoadMaster.ParentVSIndex' = '1' }
    RealServer = @{ 'LoadMaster.RSIndex' = '5'; 'LoadMaster.ParentVSIndex' = '1'; 'LoadMaster.RSAddress' = '192.0.2.2' }
}
foreach ($type in $expected.Keys) {
    $items = @($plan | Where-Object { $_.ItemType -eq 'PerformanceMonitor' -and $_.Attributes['LoadMaster.DeviceType'] -eq $type })
    if (-not $items.Count) { throw "Missing $type performance monitor with device identity." }
    foreach ($item in $items) {
        if ($item.Attributes['LoadMaster.ApiHost'] -ne 'offline.invalid') { throw "Incorrect $type API host." }
        foreach ($key in $expected[$type].Keys) {
            if ($item.Attributes[$key] -ne $expected[$type][$key]) { throw "Incorrect $type attribute $key." }
        }
    }
}
"""
        powershell(script)

    def test_loadmaster_push_requires_password_and_credential_ids(self):
        script = r"""
$ErrorActionPreference = 'Stop'
function Connect-WUGServer { throw 'Unexpected WUG operation' }
function Invoke-RestMethod { throw 'Unexpected network operation' }
function Invoke-WebRequest { throw 'Unexpected network operation' }
$setup = Join-Path (Get-Location) 'helpers\discovery\Setup-LoadMaster-Discovery.ps1'
foreach ($method in @('ApiKey', 'Password')) {
    foreach ($action in @('PushToWUG', 'DashboardAndPush')) {
        $extra = if ($method -eq 'ApiKey') { @{ WUGRestCredentialId = 101 } } else { @{} }
        try {
            & $setup -Target 'offline.invalid' -AuthMethod $method -Action $action -NonInteractive @extra
            throw 'LoadMaster push unexpectedly returned'
        }
        catch {
            if ($_.Exception.Message -notmatch 'LoadMaster WUG operations require') { throw }
        }
    }
}
"""
        powershell(script)

    def test_interactive_loadmaster_push_is_blocked_before_wug(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$fixture = Join-Path ([IO.Path]::GetTempPath()) ('wug-loadmaster-guard-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $fixture | Out-Null
try {
    Copy-Item -LiteralPath (Join-Path (Get-Location) 'helpers\discovery\Setup-LoadMaster-Discovery.ps1') -Destination $fixture
    @'
function Resolve-DiscoveryCredential { param($Name, $CredType, $ProviderLabel) return 'synthetic-key' }
function Invoke-Discovery {
    param($ProviderName, $Target, $ApiPort, $Credential)
    foreach ($name in @('test1', 'test2')) {
        [pscustomobject]@{
            Name = $name; ItemType = 'ActiveMonitor'; MonitorParams = @{}
            Attributes = @{ 'LoadMaster.DeviceType' = 'Appliance'; 'LoadMaster.ApiHost' = 'offline.invalid'; 'LoadMaster.Hostname' = 'offline' }
        }
    }
}
'@ | Set-Content -LiteralPath (Join-Path $fixture 'DiscoveryHelpers.ps1') -Encoding UTF8
    '' | Set-Content -LiteralPath (Join-Path $fixture 'DiscoveryProvider-LoadMaster.ps1') -Encoding UTF8
    function Connect-WUGServer { throw 'Unexpected WUG operation' }
    function Read-Host { param($Prompt) return $global:WugLoadMasterTestMenuChoice }
    foreach ($global:WugLoadMasterTestMenuChoice in @('1', '7')) {
        try {
            & (Join-Path $fixture 'Setup-LoadMaster-Discovery.ps1') -Target 'offline.invalid' -AuthMethod ApiKey -OutputPath $fixture
            throw 'Interactive LoadMaster push unexpectedly returned'
        }
        catch {
            if ($_.Exception.Message -notmatch 'LoadMaster WUG push is unavailable') { throw }
        }
    }
}
finally {
    Remove-Variable -Name WugLoadMasterTestMenuChoice -Scope Global -ErrorAction SilentlyContinue
    Remove-Item -LiteralPath $fixture -Recurse -Force
}
"""
        powershell(script)

    def test_strict_push_is_rejected_before_any_wug_operation(self):
        script = r"""
$ErrorActionPreference = 'Stop'
function Connect-WUGServer { throw 'Unexpected WUG operation' }
function Invoke-RestMethod { throw 'Unexpected network operation' }
function Invoke-WebRequest { throw 'Unexpected network operation' }
foreach ($provider in @('LoadMaster', 'Proxmox')) {
    $methods = if ($provider -eq 'LoadMaster') { @('ApiKey', 'Password') } else { @('Token', 'Password') }
    foreach ($method in $methods) {
        foreach ($action in @('PushToWUG', 'DashboardAndPush', '')) {
            $script = Join-Path (Join-Path (Get-Location) 'helpers\discovery') "Setup-$provider-Discovery.ps1"
            $parameters = @{ Target = 'offline.invalid'; OutputPath = (Get-Location).Path; AuthMethod = $method; RequireCompletePush = $true; NonInteractive = $true }
            if ($action) { $parameters.Action = $action }
            try {
                & $script @parameters
                throw 'Strict push unexpectedly returned'
            }
            catch {
                $expected = if ($provider -eq 'LoadMaster') {
                    'LoadMaster WUG push is unavailable|LoadMaster strict runner push requires|LoadMaster WUG operations require'
                } else { 'strict runner push is unavailable' }
                if ($_.Exception.Message -notmatch $expected) { throw }
            }
        }
    }
}
"""
        powershell(script)

    def test_mocked_plans_are_guarded_when_they_contain_secrets(self):
        script = r"""
$ErrorActionPreference = 'Stop'
$dir = Join-Path (Get-Location) 'helpers\discovery'
. (Join-Path $dir 'DiscoveryHelpers.ps1')
. (Join-Path $dir 'DiscoveryProvider-LoadMaster.ps1')
. (Join-Path $dir 'DiscoveryProvider-Proxmox.ps1')
function Invoke-LoadMasterAPI {
    param($LMHost, $LMPort, $IgnoreCertErrors, $ApiKey, $Credential, $Command, $Params)
    if ($LMHost -ne 'offline.invalid') { throw 'Unexpected host' }
    switch ($Command) {
        'stats' { return [pscustomobject]@{ CPU = [pscustomobject]@{ total = [pscustomobject]@{ Usage = 42 } } } }
        'getall' { return [pscustomobject]@{ hostname = 'offline' } }
        'listvs' { return [pscustomobject]@{ VS = @() } }
        default { throw "Unexpected mock command: $Command" }
    }
}
function Invoke-RestMethod {
    param($Uri, $Method, $Headers, $ErrorAction, $SkipCertificateCheck, $SkipHeaderValidation)
    if ($Uri -notlike 'https://offline.invalid:8006/api2/json/*') { throw 'Unexpected URL' }
    if ($Uri -like '*/cluster/status') {
        return [pscustomobject]@{ data = @([pscustomobject]@{ type = 'cluster'; quorate = 1; nodes = 1 }) }
    }
    return [pscustomobject]@{ data = @() }
}
function Invoke-WebRequest { throw 'Unexpected network operation' }
function Connect-WUGServer { throw 'Unexpected WUG operation' }
function Add-WUGMonitorTemplate { throw 'Unexpected WUG operation' }
function Add-WUGActiveMonitor { throw 'Unexpected WUG operation' }
function Add-WUGPerformanceMonitor { throw 'Unexpected WUG operation' }
function Add-WUGDeviceTemplate { throw 'Unexpected WUG operation' }
$key = 'synthetic-key+&/=value'
$token = 'user@realm!id=synthetic-token+&/=value'
$lm = @(Invoke-Discovery -ProviderName LoadMaster -Target 'offline.invalid' -Credential @{ ApiKey = $key } -IgnoreCertErrors $false)
$pve = @(Invoke-Discovery -ProviderName Proxmox -Target 'offline.invalid' -Credential @{ ApiToken = $token } -IgnoreCertErrors $false)
$encodedKey = [uri]::EscapeDataString($key)
$json = $lm | Export-DiscoveryPlan -Format JSON -IncludeParams
$csv = ($lm | Export-DiscoveryPlan -Format CSV -IncludeParams) -join "`n"
foreach ($export in @($json, $csv)) {
    if ($export.Contains($encodedKey) -or $export.Contains($key) -or $export -notlike '*REDACTED*') {
        throw 'LoadMaster API key was not redacted in exported plan.'
    }
}
$tempPlan = Join-Path ([System.IO.Path]::GetTempPath()) ("wug-safe-plan-" + [guid]::NewGuid().ToString('N') + '.clixml')
try {
    Export-DiscoveryRunnerPlan -Plan $lm -Path $tempPlan
    $raw = Get-Content -LiteralPath $tempPlan -Raw
    if ($raw.Contains($encodedKey) -or $raw.Contains($key)) { throw 'Runner plan leaked LoadMaster API key.' }
    $saved = @(Import-Clixml -LiteralPath $tempPlan)
    if (-not $saved.Count -or $saved[0].MonitorParams.RestApiUrl -notlike '*apikey=*** REDACTED ***') {
        throw 'Runner plan did not preserve the redacted URL.'
    }
}
finally {
    if (Test-Path -LiteralPath $tempPlan) { Remove-Item -LiteralPath $tempPlan }
}
$urlItem = [pscustomobject]@{
    DeviceName = 'test'; DeviceIP = 'test'; ProviderName = 'LoadMaster'; Name = 'test'
    ItemType = 'ActiveMonitor'; MonitorType = 'RestApi'; UniqueKey = 'test'; Tags = @()
    MonitorParams = @{ RestApiUrl = 'https://example.invalid/?APIKEY=first&cmd=stats&apikey=second#fragment' }
}
$urlExport = @($urlItem | Export-DiscoveryPlan -Format Object -IncludeParams)[0].MonitorParams | ConvertFrom-Json
if ($urlExport.RestApiUrl -cne 'https://example.invalid/?APIKEY=*** REDACTED ***&cmd=stats&apikey=*** REDACTED ***#fragment') {
    throw 'URL query redaction did not preserve non-secret components.'
}
foreach ($plan in @(
    @{ name = 'LoadMaster'; items = $lm; auth = 'ApiKey' },
    @{ name = 'Proxmox'; items = $pve; auth = 'Token' }
)) {
    $active = @($plan.items | Where-Object { $_.ItemType -eq 'ActiveMonitor' })
    $perf = @($plan.items | Where-Object { $_.ItemType -eq 'PerformanceMonitor' })
    if (-not $active.Count -or -not $perf.Count) { throw "$($plan.name) mock did not generate both monitor types." }
    foreach ($item in @($active) + @($perf)) {
        if ($plan.name -eq 'LoadMaster') {
            $expected = 'apikey=' + [uri]::EscapeDataString($key)
            if (-not $item.MonitorParams.RestApiUrl.Contains($expected)) {
                throw "LoadMaster $($item.ItemType) did not expose the encoded key in its URL."
            }
        }
        elseif ($item.MonitorParams.RestApiCustomHeader -cne "Authorization:PVEAPIToken=$token") {
            throw "Proxmox $($item.ItemType) did not expose the token in its custom header."
        }
    }
    $setup = Join-Path $dir "Setup-$($plan.name)-Discovery.ps1"
    foreach ($action in @('PushToWUG', 'DashboardAndPush')) {
        try {
            & $setup -Target 'offline.invalid' -OutputPath (Get-Location).Path -AuthMethod $plan.auth -Action $action -RequireCompletePush -NonInteractive
            throw "$($plan.name) $action unexpectedly returned"
        }
        catch {
            $expected = if ($plan.name -eq 'LoadMaster') {
                'LoadMaster WUG push is unavailable|LoadMaster WUG operations require'
            } else { 'strict runner push is unavailable' }
            if ($_.Exception.Message -notmatch $expected) { throw }
        }
    }
    [pscustomobject]@{ Provider = $plan.name; Active = $active.Count; Performance = $perf.Count } |
        ConvertTo-Json -Compress | Write-Output
}
"""
        output = powershell(script)
        rows = [json.loads(line) for line in output.splitlines() if line.startswith("{")]
        self.assertEqual({row["Provider"] for row in rows}, {"LoadMaster", "Proxmox"})
        for row in rows:
            self.assertGreater(row["Active"], 0)
            self.assertGreater(row["Performance"], 0)


if __name__ == "__main__":
    unittest.main()
