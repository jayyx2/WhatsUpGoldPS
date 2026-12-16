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

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBTskxzeE14wWrL
# bHG0FQSmlvPtX7R80hQdog1vNoQGRqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCB8
# PkFyOW0NYQeuMPzu9mQ+IAPlYF01zG6tY93GTYt44DANBgkqhkiG9w0BAQEFAASC
# AgBXIIZ/42oqgXG61WUMKPlvY2RSYNvXa9mBO59PwREdkcgowlZPJbzCq4sADs2V
# DNmJYoWWdSzDiy6/goTvv47+JjvPA3a0b0EBhtj+XxR9SXO4J862YnQp6PWtvgvs
# x6wrkn5MbeEVhb57xtP93Ju4oeKdJiRrohb/0VhT5NTfGrDko6A8VbZ0RupKt3eu
# 0bF/DfryClNxLQPvJNgSqbdVGuz9fpmKaiyAo+3yYaLAQQGLJ7HMOPmkj0sC5UfE
# aNVY46uruIGRpnwXhi3zrSRg5mbGFQHyoofuNmhSkRaoLjHDTAvO0jbW6yblBux2
# dt2eTrFSOJUDeIxTlzfKZtwK4alwiGmmSRuh8s+nlZQqLSZzkBDNhb2AOPXuzIk0
# gZq4agdVTiQQB6PIU8aLqsbgUZ9NHtBWs8CNr0NpiOOIzU0yD0HVlqb+r7zSjGIi
# 35jgQG5jbJds2phKwuqWrTtEdNqPkDmK7RucNDHt+xdsZbcJZ5JaFtAvxls+skk8
# e59LDO0xWrMWCk03wRfIvWITUdWALmQ+jPbTCdDz1BLgCVVXsd7bTNFd+ergIbzY
# +UJqW3IOChyr0QNEsfJwBi65L1QzN2Z60NOOoyUfuqH+zLNHMLyKl6LJLPC9XO2+
# MqKs9fqK20PbWnE4YmjsR4Af6Iie8Om8ek4c3STtUbX2zqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTYxMjAyNDVaMC8GCSqGSIb3DQEJBDEiBCB6cKON1jfC
# MgVzBM5BUp59XbfZvtZuYMNavRyO8JILiTANBgkqhkiG9w0BAQEFAASCAgBlvb7i
# 7zNERJPRVcf7/ou8goj220F8mA9LoetmzTS8K3WFPamekvH06ON21oqwRBUw7ecv
# BB9yEWxWDJfyWl4XV+utGdTkJpg4Y73EhDbHELpZPHefC7JZEH+3YyGph7QiIPmO
# +rMzPbr/iv4CIFw8wsrP6sBi3SWqmm5zju6D/DSu1gWT0vcnt3914dRVfq5YkAbl
# G3uls2tfEjFPUKLOFj7OIi6cJ7vPrbVxklhDHv1BwoFM4ayHVcZtBA4SdBxVH6ix
# fZGCgdB7ERYktuTPbSRaYS3iok7SQC22GTTt8jqiy10g/ialLkc7Cn35l4iaSg0Q
# RexS+Dz4BekPW+MdxbAon235itojC7NhA1Ond62MgsMV7Ok9V5WFr1MIw9UqtFvO
# 8AEBXqeypnZr9ITKd4ZfMhvWNBvF14jVGMFHXXqozgGKAAm9m9btWiyr7nEx1b9f
# wAtlqL2GYv/Kru38vqPDAe7orRCK3VF5OSE4u2YL0K3YTSnT8erEuZO1xlFKwAD1
# LKIJkqkjfvixe3o1PafSa2TzHbThEGhvAf3Bzr4nv7WKTT0yN+iD2c/+cwtcI/hr
# fdwxc4nh0KLniSyXGXT5JVqjcmVAudT2P9BnBqHLfH9N3ik5U6r2a9E1TmveVzFX
# JGC3D2s5lMer8h+Wh8RrsviJnsBs0wmqkX+yHQ==
# SIG # End signature block
