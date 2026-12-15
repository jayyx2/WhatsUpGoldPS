#requires -Version 5.1
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '..\inventory\InventoryHelpers.ps1')
. (Join-Path $PSScriptRoot '..\inventory\InventoryAttributeSync.ps1')

function Assert-Equal {
    param($Expected, $Actual, [string]$Message = 'Values did not match.')
    if ($Expected -cne $Actual) {
        throw "$Message Expected '$Expected', got '$Actual'."
    }
}

function Assert-True {
    param([bool]$Value, [string]$Message)
    if (-not $Value) {
        throw $Message
    }
}

$script:attributes = @(
    [pscustomobject]@{ name = 'WhatsUpGoldPS.Inventory.Manufacturer'; value = 'Vendor A'; attributeId = 1 }
    [pscustomobject]@{ name = 'WhatsUpGoldPS.Inventory.FirmwareVersion'; value = '1.0'; attributeId = 2 }
    [pscustomobject]@{ name = 'Manual.Inventory.HardwareRevision'; value = 'Operator value'; attributeId = 3 }
)
$script:writeCalls = New-Object System.Collections.Generic.List[string]
$script:writeFailureName = $null
$script:ignoreWriteName = $null
$script:getCalls = 0

function Get-WUGDeviceAttribute {
    [CmdletBinding()]
    param([int[]]$DeviceId, [string[]]$Names, [int]$Limit = 250)
    $script:getCalls++
    return @($script:attributes | Where-Object { $_.name -in $Names })
}

function Set-WUGDeviceAttribute {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([int[]]$DeviceId, [string]$Name, [string]$Value)
    if ($script:writeFailureName -eq $Name) {
        throw 'Synthetic write failure.'
    }
    if ($PSCmdlet.ShouldProcess("Device $DeviceId, Attribute '$Name'", 'Set attribute')) {
        $script:writeCalls.Add($Name)
        if ($script:ignoreWriteName -eq $Name) {
            return
        }
        $existing = @($script:attributes | Where-Object { $_.name -ieq $Name })
        if ($existing.Count -gt 0) {
            $existing[0].value = $Value
        }
        else {
            $script:attributes += [pscustomobject]@{
                name = $Name
                value = $Value
                attributeId = $script:attributes.Count + 1
            }
        }
    }
}

$global:WUGBearerHeaders = @{ Authorization = 'fixture' }
$global:WhatsUpServerBaseURI = 'https://wug.fixture'
$record = [pscustomobject][ordered]@{
    DeviceId = 42
    DeviceName = 'Fixture-Router'
    IPAddress = '192.0.2.42'
    DeviceGroup = 'Core'
    Manufacturer = 'Vendor A'
    ProductFamily = $null
    Model = 'Model X'
    FirmwareVersion = '2.0'
    SerialNumber = 'SN-42'
    HardwareRevision = 'B'
    OperatingSystem = 'Network OS'
    DeviceType = 'Router'
    CollectedAt = '2026-01-01T00:00:00Z'
    LastSuccessfulCollectionAt = '2026-01-01T00:00:00Z'
    CollectionStatus = 'Collected'
    ManagementProtocol = 'SNMP'
    Classification = 'Unclassified'
    Components = @()
    NativeInventory = $null
    Synchronization = @()
}
$manualMap = @{ HardwareRevision = 'Manual.Inventory.HardwareRevision' }
$manualNames = @('Manual.Inventory.HardwareRevision')

$preview = Sync-WUGInventoryAttributes -Inventory @($record) `
    -AttributeNameMap $manualMap -ManuallyManagedAttributeNames $manualNames -WhatIf
Assert-Equal 0 $script:writeCalls.Count 'WhatIf attempted to write WUG attributes.'
Assert-True $preview.WhatIf 'The preview result did not identify WhatIf mode.'
Assert-Equal 'Synchronized' $preview.Results[0].SynchronizationStatus 'An already matching attribute was not verified.'
Assert-Equal 'Update Pending' $preview.Results[1].SynchronizationStatus 'WhatIf did not mark a changed value pending.'
Assert-True ($preview.Results[1].Error -match 'WhatIf prevented the write') 'The dry-run limitation was not explained.'
Assert-Equal 'Manually Managed' $preview.Results[4].SynchronizationStatus 'A manually managed attribute was not preserved.'
Assert-Equal 'WUG Device Attribute' $preview.Results[2].TargetStorage 'The target was not identified as a custom WUG attribute.'
Assert-Equal 'Native Field Not Writable' (Get-WUGInventoryReportData -Inventory @($record)).Synchronization[2].SynchronizationStatus `
    'Custom attribute preview changed the separate native-field state.'

$synced = Sync-WUGInventoryAttributes -Inventory @($record) `
    -AttributeNameMap $manualMap -ManuallyManagedAttributeNames $manualNames -Confirm:$false
Assert-Equal 3 $script:writeCalls.Count 'Expected writes for model, firmware and serial number.'
Assert-Equal 'Synchronized' $synced.Results[1].SynchronizationStatus 'The model value was not verified.'
Assert-Equal 'Synchronized' $synced.Results[2].SynchronizationStatus 'The firmware value was not verified after read-back.'
Assert-Equal '2.0' $synced.Results[2].VerifiedAttributeValue 'The verified firmware value was incorrect.'
Assert-Equal $true $synced.Results[2].Verified 'Firmware was not marked verified.'
Assert-Equal 'Model X' (@($script:attributes | Where-Object { $_.name -eq 'WhatsUpGoldPS.Inventory.Model' })[0].value) `
    'A new model attribute was not created.'
Assert-Equal 'SN-42' (@($script:attributes | Where-Object { $_.name -eq 'WhatsUpGoldPS.Inventory.SerialNumber' })[0].value) `
    'A new serial-number attribute was not created.'
Assert-Equal $null $record.PSObject.Properties['AttributeSynchronization'] 'Sync mutated the caller input instead of returning an augmented record.'

$reports = Get-WUGInventoryReportData -Inventory $synced.Inventory
Assert-Equal 5 $reports.AttributeSynchronization.Count 'Attribute synchronization rows were not projected for reporting.'
Assert-Equal 'Synchronized' $reports.AttributeSynchronization[2].SynchronizationStatus `
    'The attribute report did not preserve verified status.'
Assert-Equal 'WUG Device Attribute' $reports.AttributeSynchronization[2].TargetStorage `
    'The attribute report did not identify its storage target.'
Assert-Equal 'Native Field Not Writable' $reports.Synchronization[2].SynchronizationStatus `
    'The attribute result was incorrectly represented as a native inventory write.'

$script:attributes | Where-Object { $_.name -eq 'WhatsUpGoldPS.Inventory.FirmwareVersion' } |
    ForEach-Object { $_.value = '1.0' }
$script:writeFailureName = 'WhatsUpGoldPS.Inventory.FirmwareVersion'
$failedWrite = Sync-WUGInventoryAttributes -Inventory @($record) `
    -AttributeNameMap $manualMap -ManuallyManagedAttributeNames $manualNames -Confirm:$false -WarningAction SilentlyContinue
Assert-Equal 'Update Failed' $failedWrite.Results[2].SynchronizationStatus 'A rejected write was reported as successful.'
Assert-Equal 'Synthetic write failure.' $failedWrite.Results[2].Error 'The write failure details were lost.'

$script:writeFailureName = $null
$script:ignoreWriteName = 'WhatsUpGoldPS.Inventory.FirmwareVersion'
$readbackFailure = Sync-WUGInventoryAttributes -Inventory @($record) `
    -AttributeNameMap $manualMap -ManuallyManagedAttributeNames $manualNames -Confirm:$false -WarningAction SilentlyContinue
Assert-Equal 'Update Failed' $readbackFailure.Results[2].SynchronizationStatus `
    'A mismatched read-back was reported as synchronized.'
Assert-True ($readbackFailure.Results[2].Error -match 'read-back did not match') 'The read-back mismatch was not explained.'

$incomplete = [pscustomobject]@{
    DeviceId = 43
    DeviceName = 'Fixture-Partial'
    IPAddress = '192.0.2.43'
    Manufacturer = $null
    Model = $null
    FirmwareVersion = $null
    SerialNumber = $null
    HardwareRevision = $null
}
$callsBeforeUnavailable = $script:getCalls
$unavailable = Sync-WUGInventoryAttributes -Inventory @($incomplete)
Assert-Equal 'Collection Unavailable' $unavailable.Results[0].SynchronizationStatus `
    'Missing collected data was not distinguished from a failed update.'
Assert-Equal $callsBeforeUnavailable $script:getCalls 'Missing collected data unexpectedly queried WUG.'
$failedCollectionRecord = [pscustomobject]@{
    DeviceId = 44
    DeviceName = 'Fixture-Failed'
    Manufacturer = 'Stale manufacturer'
    Model = 'Stale model'
    FirmwareVersion = 'Stale firmware'
    SerialNumber = 'Stale serial'
    HardwareRevision = 'Stale revision'
    CollectionStatus = 'Failed'
}
$callsBeforeFailure = $script:getCalls
$writesBeforeFailure = $script:writeCalls.Count
$failedCollection = Sync-WUGInventoryAttributes -Inventory @($failedCollectionRecord)
Assert-Equal 'Collection Unavailable' $failedCollection.Results[0].SynchronizationStatus `
    'Failed collection data was not prevented from synchronization.'
Assert-Equal $callsBeforeFailure $script:getCalls 'Failed collection unexpectedly queried WUG.'
Assert-Equal $writesBeforeFailure $script:writeCalls.Count 'Failed collection data was written to WUG.'

$outputPath = Join-Path $env:TEMP "WUGInventoryAttributeSync-$PID"
try {
    $export = Export-WUGInventoryReports -Inventory $synced.Inventory -OutputPath $outputPath -Offline
    Assert-True (Test-Path -LiteralPath (Join-Path $outputPath 'Inventory-Attribute-Synchronization.csv')) `
        'Attribute synchronization CSV was not generated.'
    Assert-True (@($export.DashboardPaths | Where-Object { $_ -like '*Inventory-Attribute-Synchronization.html' }).Count -eq 1) `
        'The shared reporting engine did not generate the attribute synchronization dashboard.'
}
finally {
    if (Test-Path -LiteralPath $outputPath -PathType Container) {
        Remove-Item -LiteralPath $outputPath -Recurse -Force
    }
}

'All WUG inventory attribute synchronization tests passed.'
