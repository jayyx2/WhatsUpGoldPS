#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '..\inventory\InventoryHelpers.ps1')

function Assert-Equal {
    param($Expected, $Actual)
    if ($Expected -cne $Actual) { throw "Line $((Get-PSCallStack)[1].ScriptLineNumber): expected '$Expected', got '$Actual'." }
}
function New-SnmpRow {
    param($Oid, $Value, $Type = 'OctetString')
    [pscustomobject]@{ OID = $Oid; Value = $Value; Type = $Type }
}
$prefix = '1.3.6.1.2.1.47.1.1.1.1'
$system = @((New-SnmpRow '1.3.6.1.2.1.1.1.0' 'fixture OS'))
$entity = @(
    (New-SnmpRow "$prefix.5.1" '3' 'Integer32')
    (New-SnmpRow "$prefix.8.1" '7.1')
    (New-SnmpRow "$prefix.10.1" 'serial')
    (New-SnmpRow "$prefix.11.1" 'vendor')
    (New-SnmpRow "$prefix.13.1" 'model')
    (New-SnmpRow "$prefix.5.2" '9' 'Integer32')
    (New-SnmpRow "$prefix.8.2" 'module firmware')
)
$result = ConvertFrom-WUGSnmpInventory -SystemRows $system -EntityRows $entity
Assert-Equal 'Identified' $result.ChassisIdentityStatus
Assert-Equal '7.1' $result.FirmwareVersion
Assert-Equal 'vendor' $result.Manufacturer
Assert-Equal 'serial' $result.SerialNumber
Assert-Equal 2 $result.Components.Count
Assert-Equal 'fixture OS' $result.System.Description

$ambiguous = ConvertFrom-WUGSnmpInventory -SystemRows @() -EntityRows ($entity + @((New-SnmpRow "$prefix.5.3" '3' 'Integer32')))
Assert-Equal 'Ambiguous' $ambiguous.ChassisIdentityStatus
Assert-Equal $null $ambiguous.FirmwareVersion
$empty = ConvertFrom-WUGSnmpInventory -SystemRows @() -EntityRows @()
Assert-Equal 'Unavailable' $empty.ChassisIdentityStatus
Assert-Equal $true (Test-WUGInventoryAddressInSubnet -IPAddress '192.168.1.255' -Subnet '192.168.1.0/24')
Assert-Equal $true (Test-WUGInventoryAddressInSubnet -IPAddress '192.168.0.3' -Subnet '192.168.1.0/23')
Assert-Equal $false (Test-WUGInventoryAddressInSubnet -IPAddress '192.168.2.3' -Subnet '192.168.1.0/23')
$invalidSubnetRejected = $false
try { Test-WUGInventoryAddressInSubnet -IPAddress '192.168.1.10' -Subnet '192.168.1.0/33' | Out-Null }
catch { $invalidSubnetRejected = $true }
Assert-Equal $true $invalidSubnetRejected
$incomplete = ConvertFrom-WUGSnmpInventory -SystemRows @() -EntityRows @(
    (New-SnmpRow "$prefix.5.1" '3' 'Integer32')
    (New-SnmpRow "$prefix.13.2" 'unclassified module')
)
Assert-Equal 'Identified' $incomplete.ChassisIdentityStatus
Assert-Equal $null $incomplete.Model

$duplicateRejected = $false
try { ConvertFrom-WUGSnmpInventory -SystemRows @() -EntityRows ($entity + $entity[0]) | Out-Null }
catch { $duplicateRejected = $true }
Assert-Equal $true $duplicateRejected

function Invoke-InterfaceGroupSnmpWalk {
    param($Target, $Oid, $Credential, $Port, $Timeout)
    if ($script:walkMode -eq 'empty') { return }
    if ($script:walkMode -eq 'failed') { throw 'SNMP walk failed' }
    if ($Oid -eq '1.3.6.1.2.1.1') { return $system }
    if ($script:walkMode -eq 'success') { return $entity }
    throw 'ENTITY walk failed'
}
$script:walkMode = 'partial'
$collected = Get-WUGSnmpInventory -Target 'fixture' -Credential @{ Version = 'V2'; Community = 'secret-fixture' }
Assert-Equal 'Partial' $collected.CollectionStatus
Assert-Equal 'Failed' $collected.Raw.Entity.Status
Assert-Equal 'ENTITY walk failed' $collected.Raw.Entity.Error
Assert-Equal $null $collected.NativeInventory
Assert-Equal 0 $collected.Synchronization.Count
if (($collected | ConvertTo-Json -Depth 10) -match 'secret-fixture') { throw 'Credential leaked into inventory.' }
$script:walkMode = 'success'
$collected = Get-WUGSnmpInventory -Target 'fixture' -Credential @{ Version = 'V2'; Community = 'secret-fixture' }
Assert-Equal 'Collected' $collected.CollectionStatus
Assert-Equal '7.1' $collected.Normalized.FirmwareVersion
$inventoryRecord = New-WUGInventoryRecord -Device ([pscustomobject]@{ id = 42; name = 'Fixture'; networkAddress = '192.0.2.42'; os = 'Network OS' }) `
    -Collection $collected -DeviceGroups @('Core')
Assert-Equal 42 $inventoryRecord.DeviceId
Assert-Equal 'Core' $inventoryRecord.DeviceGroup
Assert-Equal '7.1' $inventoryRecord.FirmwareVersion
Assert-Equal 'Native Field Not Writable' (Get-WUGInventoryReportData -Inventory @($inventoryRecord)).Synchronization[2].SynchronizationStatus
$script:walkMode = 'empty'
$collected = Get-WUGSnmpInventory -Target 'fixture' -Credential @{ Version = 'V2'; Community = 'secret-fixture' }
Assert-Equal 'Unavailable' $collected.CollectionStatus
$script:walkMode = 'failed'
$collected = Get-WUGSnmpInventory -Target 'fixture' -Credential @{ Version = 'V2'; Community = 'secret-fixture' }
Assert-Equal 'Failed' $collected.CollectionStatus

$record = [pscustomobject]@{
    DeviceId = 11
    DeviceName = 'Router-A'
    IPAddress = '192.0.2.1'
    Manufacturer = 'Vendor A'
    ProductFamily = $null
    Model = 'Model X'
    FirmwareVersion = '1.2'
    SerialNumber = 'SN-1'
    HardwareRevision = 'A'
    OperatingSystem = 'Network OS'
    DeviceType = 'Router'
    DeviceGroup = 'Core'
    CollectedAt = '2026-01-01T00:00:00Z'
    LastSuccessfulCollectionAt = '2026-01-01T00:00:00Z'
    CollectionStatus = 'Collected'
    ManagementProtocol = 'SNMP'
    Classification = 'Unclassified'
    Components = @([pscustomobject]@{ Name = 'Chassis'; Manufacturer = 'Vendor A'; Model = 'Model X'; FirmwareVersion = '1.2'; SerialNumber = 'SN-1' })
    RawCollectedData = $null
    NativeInventory = $null
    Synchronization = @()
}
$partial = [pscustomobject]@{
    DeviceId = 12; DeviceName = 'Router-B'; IPAddress = '192.0.2.2'
    Manufacturer = $null; Model = $null; FirmwareVersion = $null; SerialNumber = 'SN-2'
    HardwareRevision = $null; DeviceType = 'Router'; DeviceGroup = 'Edge'
    CollectionStatus = 'Failed'; LastSuccessfulCollectionAt = $null
    Classification = 'Unclassified'; ManagementProtocol = 'SNMP'
    Components = @(); NativeInventory = $null; Synchronization = @()
}
$reports = Get-WUGInventoryReportData -Inventory @($record, $partial)
Assert-Equal 2 $reports.Completeness[0].ScopeDeviceCount
Assert-Equal 2 $reports.Completeness[0].Count
Assert-Equal 100 $reports.Completeness[0].Percentage
Assert-Equal 50 $reports.Completeness[1].Percentage
Assert-Equal 1 $reports.Completeness[5].Count
Assert-Equal 1 $reports.Completeness[6].Count
Assert-Equal 1 $reports.Completeness[7].Count
Assert-Equal 0 $reports.Completeness[8].Count
Assert-Equal 0 $reports.Completeness[9].Count
Assert-Equal 0 $reports.Completeness[10].Count
Assert-Equal 2 $reports.Firmware.Count
Assert-Equal '1.2' @($reports.Firmware | Where-Object { $_.FirmwareVersion -eq '1.2' })[0].FirmwareVersion
Assert-Equal 'Unknown' @($reports.Firmware | Where-Object { $_.FirmwareVersion -eq 'Unknown' })[0].FirmwareVersion
Assert-Equal 0 $reports.OT.Count
Assert-Equal 'Native Field Not Writable' $reports.Synchronization[2].SynchronizationStatus
Assert-Equal '1.2' $reports.Synchronization[2].CollectedValue
$record.Synchronization = @([pscustomobject]@{
    CollectedAttribute = 'FirmwareVersion'
    TargetNativeField = 'firmware'
    SynchronizationStatus = 'Synchronized'
    Verified = $false
    VerifiedNativeValue = $null
})
$reports = Get-WUGInventoryReportData -Inventory @($record)
Assert-Equal 'Update Pending' $reports.Synchronization[2].SynchronizationStatus
$record.Synchronization[0].Verified = $true
$record.Synchronization[0].VerifiedNativeValue = '1.2'
$reports = Get-WUGInventoryReportData -Inventory @($record)
Assert-Equal 'Synchronized' $reports.Synchronization[2].SynchronizationStatus
$record.Synchronization[0].VerifiedNativeValue = '1.3'
$reports = Get-WUGInventoryReportData -Inventory @($record)
Assert-Equal 'Update Pending' $reports.Synchronization[2].SynchronizationStatus
$record.Synchronization = @()
$record.Classification = 'OT'
$reports = Get-WUGInventoryReportData -Inventory @($record, $partial)
Assert-Equal 1 $reports.OT.Count
Assert-Equal 'OT' $reports.OT[0].Classification
$emptyReports = Get-WUGInventoryReportData -Inventory @()
Assert-Equal 0 $emptyReports.Completeness[0].ScopeDeviceCount
Assert-Equal 0 $emptyReports.Completeness[0].Percentage

$script:wrapperWalkMode = 'success'
$script:wrapperDevices = @(
    [pscustomobject]@{ id = 101; name = 'Fixture OT'; networkAddress = '192.0.2.10'; os = 'Network OS' },
    [pscustomobject]@{ id = 102; name = 'Fixture IT'; networkAddress = '192.0.2.20'; os = 'Network OS' },
    [pscustomobject]@{ id = 103; name = 'Out of scope'; networkAddress = '198.51.100.10'; os = 'Network OS' },
    [pscustomobject]@{ id = 104; name = 'No address'; os = 'Network OS' }
)
function Initialize-DiscoveryVault {}
function Get-DiscoveryCredential {
    param([string]$Name)
    if ($Name -ne 'Fixture SNMP Profile') { throw "Unexpected vault name: $Name" }
    return @{ Fixture = $true }
}
function ConvertTo-InterfaceGroupSnmpCredential {
    param([string]$Name, [string]$Version, $Stored)
    return [pscustomobject]@{ Parameters = @{ Version = $Version; Community = 'fixture-secret' } }
}
function Get-WUGDevice {
    param([int[]]$DeviceId, [string]$View)
    if ($DeviceId) { return @($script:wrapperDevices | Where-Object { $_.id -in $DeviceId }) }
    return $script:wrapperDevices
}
function Get-WUGDeviceGroupMembership {
    param([string]$DeviceId)
    return [pscustomobject]@{ displayName = 'Core' }
}
function Get-WUGDeviceTemplate {
    param([int]$DeviceId, [string]$Options)
    return [pscustomobject]@{ layer2Data = [pscustomobject]@{ FixtureReadOnlySnapshot = $true } }
}
function Invoke-InterfaceGroupSnmpWalk {
    param($Target, $Oid, $Credential, $Port, $Timeout)
    if ($script:wrapperWalkMode -eq 'failed') { throw 'Fixture SNMP failure' }
    if ($Oid -eq '1.3.6.1.2.1.1') { return $system }
    if ($Oid -eq '1.3.6.1.2.1.47.1.1.1.1') { return $entity }
    throw "Unexpected OID: $Oid"
}
$global:WUGBearerHeaders = @{ Authorization = 'fixture' }
$global:WhatsUpServerBaseURI = 'https://wug.fixture'
$wrapped = @(Get-WUGInventory -Subnet @('192.0.2.0/24') -SnmpCredentialName 'Fixture SNMP Profile' `
    -ClassificationByDeviceId @{ '101' = 'OT' })
Assert-Equal 2 $wrapped.Count
Assert-Equal 101 $wrapped[0].DeviceId
Assert-Equal 'OT' $wrapped[0].Classification
Assert-Equal 'Unclassified' $wrapped[1].Classification
Assert-Equal 'Core' $wrapped[0].DeviceGroup
Assert-Equal $true $wrapped[0].NativeInventory.FixtureReadOnlySnapshot
$wrappedReports = Get-WUGInventoryReportData -Inventory $wrapped
Assert-Equal 1 $wrappedReports.OT.Count
$script:wrapperWalkMode = 'failed'
$failedWrapped = @(Get-WUGInventory -SnmpCredentialName 'Fixture SNMP Profile' -SkipGroups -SkipNativeInventory)
Assert-Equal 'Failed' $failedWrapped[0].CollectionStatus
Assert-Equal 'Failed' $failedWrapped[2].CollectionStatus
Assert-Equal 'Unavailable' $failedWrapped[3].CollectionStatus
Assert-Equal $true ([string]::IsNullOrWhiteSpace($failedWrapped[3].IPAddress))
if (($failedWrapped | ConvertTo-Json -Depth 10) -match 'fixture-secret') { throw 'SNMP credential leaked through the WUG inventory wrapper.' }
Remove-Variable -Name WUGBearerHeaders, WhatsUpServerBaseURI -Scope Global -ErrorAction SilentlyContinue

$outputPath = Join-Path $env:TEMP ('WhatsUpGoldPS-Inventory-Test-' + [guid]::NewGuid().ToString('N'))
try {
    $export = Export-WUGInventoryReports -Inventory @($record, $partial) -OutputPath $outputPath
    Assert-Equal 2 $export.ScopeDeviceCount
    Assert-Equal 6 $export.DashboardPaths.Count
    foreach ($path in $export.DashboardPaths) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Dashboard file was not generated: $path" }
    }
    if (-not (Test-Path -LiteralPath (Join-Path $outputPath 'Inventory-Data.json') -PathType Leaf)) {
        throw 'Inventory JSON export was not generated.'
    }
    $node = Get-Command node.exe -ErrorAction SilentlyContinue
    if ($node) {
        $dashboardTestPath = Join-Path $outputPath 'dashboard-filter-test.js'
        $dashboardTest = @'
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const template = fs.readFileSync(process.argv[2], 'utf8').replace(/^\uFEFF/, '');
const match = template.match(/function applyCardFilter\(groupIndex, cardIndex\) \{[\s\S]*?\n    \}/);
assert(match, 'applyCardFilter was not found in the shared dashboard template');
const context = vm.createContext({});
const source = `
var activeCards = {};
var cardGroups = [
  {cards:[{filterField:'__total__'},{filterField:'Manufacturer',filterValues:['A']},{filterField:'Manufacturer',filterValues:['B']}]},
  {cards:[{filterField:'__total__'},{filterField:'DeviceGroup',filterValues:['Core']},{filterField:'DeviceGroup',filterValues:['Edge']}]}
];
var allData = [
  {DeviceName:'A Core',Manufacturer:'A',DeviceGroup:'Core'},
  {DeviceName:'A Edge',Manufacturer:'A',DeviceGroup:'Edge'},
  {DeviceName:'B Core',Manufacturer:'B',DeviceGroup:'Core'}
];
var displayed = allData.slice();
var $table = {bootstrapTable:function(){return this;}};
function $(selector) { return {removeClass:function(){},addClass:function(){}}; }
function matchesFilterValues(value, filters) { return filters.indexOf(String(value)) >= 0; }
function setTableData(rows) { displayed = rows; }
${match[0]}
this.apply = applyCardFilter;
this.rows = function() { return displayed; };
`;
vm.runInContext(source, context);
const names = () => Array.from(context.rows(), row => row.DeviceName);
context.apply(0, 1);
context.apply(1, 1);
assert.deepStrictEqual(names(), ['A Core'], 'filters from both groups must intersect');
context.apply(0, 2);
assert.deepStrictEqual(names(), ['B Core'], 'changing one group must retain the other group');
context.apply(1, 0);
assert.deepStrictEqual(names(), ['B Core'], 'the total card must clear only its own group');
context.apply(0, 2);
assert.deepStrictEqual(names(), ['A Core','A Edge','B Core'], 'toggling the remaining filter must restore all rows');
console.log('PASS: shared dashboard card filters combine and clear independently');
'@
        [System.IO.File]::WriteAllText($dashboardTestPath, $dashboardTest, [System.Text.UTF8Encoding]::new($true))
        $templatePath = Join-Path $PSScriptRoot '..\reports\Dynamic-Dashboard-Template.html'
        & $node.Source $dashboardTestPath $templatePath
        if ($LASTEXITCODE -ne 0) { throw 'Shared dashboard filter JavaScript test failed.' }
    }
}
finally {
    if (Test-Path -LiteralPath $outputPath) { Remove-Item -LiteralPath $outputPath -Recurse -Force }
}
Write-Output 'SNMP inventory tests passed.'
