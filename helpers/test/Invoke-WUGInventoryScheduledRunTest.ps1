#requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '..\inventory\Invoke-WUGInventoryScheduledRun.ps1')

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

$script:callLog = [System.Collections.Generic.List[string]]::new()
$script:mockMode = 'Success'
$script:capturedInventoryParameters = $null
$script:capturedReportParameters = $null
$script:historyDirectoryExists = $false
$script:latestSnapshotExists = $false
$script:capturedSnapshotPath = $null
$script:capturedLatestPath = $null
$script:capturedHistoryReportParameters = $null
$script:capturedPreviousSnapshot = $null
$script:capturedCurrentSnapshot = $null
$script:capturedSyncParameters = $null
$script:previousSnapshot = [pscustomobject]@{
    SchemaVersion = 1
    ExportedAtUtc = '2026-01-01T00:00:00Z'
    Records = @([pscustomobject]@{ DeviceId = 42; CollectionStatus = 'Collected' })
}

function Connect-WUGServer {
    [CmdletBinding()]
    param([switch]$AutoConnect)
    $script:callLog.Add('Connect')
    if (-not $AutoConnect) {
        throw 'Connect-WUGServer was not asked to use the protected connection.'
    }
    if ($script:mockMode -eq 'ConnectFailure') {
        throw 'Synthetic connection failure.'
    }
}

function Disconnect-WUGServer {
    [CmdletBinding()]
    param()
    $script:callLog.Add('Disconnect')
}

function Get-WUGInventory {
    [CmdletBinding()]
    param(
        [int[]]$DeviceId,
        [string[]]$Subnet,
        [string]$SnmpCredentialName,
        [string]$SnmpVersion,
        [int]$SnmpPort,
        [int]$Timeout,
        [hashtable]$ClassificationByDeviceId,
        [switch]$SkipGroups,
        [switch]$SkipNativeInventory
    )
    $script:callLog.Add('Collect')
    $script:capturedInventoryParameters = $PSBoundParameters
    if ($script:mockMode -eq 'InventoryFailure') {
        throw 'Synthetic inventory failure.'
    }
    return @([pscustomobject]@{ DeviceId = 42; CollectionStatus = 'Collected' })
}

function Sync-WUGInventoryAttributes {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [object[]]$Inventory,
        [hashtable]$AttributeNameMap,
        [string[]]$ManuallyManagedAttributeNames
    )
    $script:callLog.Add('AttributeSync')
    $script:capturedSyncParameters = $PSBoundParameters
    return [pscustomobject]@{
        Inventory = @($Inventory)
        Results = @([pscustomobject]@{ DeviceId = 42; SynchronizationStatus = 'Update Pending' })
    }
}

function Export-WUGInventoryReports {
    [CmdletBinding()]
    param(
        [object[]]$Inventory,
        [string]$OutputPath,
        [switch]$Offline
    )
    $script:callLog.Add('Export')
    $script:capturedReportParameters = $PSBoundParameters
    if ($script:mockMode -eq 'ExportFailure') {
        throw 'Synthetic report failure.'
    }
    return [pscustomobject]@{ OutputPath = $OutputPath; InventoryCount = $Inventory.Count }
}

function Export-WUGInventorySnapshot {
    [CmdletBinding()]
    param([object[]]$Inventory, [string]$Path)
    $script:callLog.Add('Snapshot')
    $script:capturedSnapshotPath = $Path
    $script:capturedCurrentSnapshot = [pscustomobject]@{
        SchemaVersion = 1
        ExportedAtUtc = '2026-12-15T00:00:00Z'
        Records = @($Inventory)
    }
    return $script:capturedCurrentSnapshot
}

function Import-WUGInventorySnapshot {
    [CmdletBinding()]
    param([string]$Path)
    $script:callLog.Add('Import')
    $script:capturedLatestPath = $Path
    return $script:previousSnapshot
}

function Compare-WUGInventorySnapshots {
    [CmdletBinding()]
    param($PreviousSnapshot, $CurrentSnapshot)
    $script:callLog.Add('Compare')
    $script:capturedPreviousSnapshot = $PreviousSnapshot
    $script:capturedCurrentSnapshot = $CurrentSnapshot
    if ($script:mockMode -eq 'CompareFailure') {
        throw 'Synthetic comparison failure.'
    }
    return [pscustomobject]@{
        AddedDevices = @()
        RemovedDevices = @()
        ChangedDevices = @()
        PreviousSnapshot = $PreviousSnapshot
        CurrentSnapshot = $CurrentSnapshot
    }
}

function Export-WUGInventoryHistoryReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Comparison,
        [string]$OutputPath,
        [switch]$Offline
    )
    $script:callLog.Add('HistoryReport')
    $script:capturedHistoryReportParameters = $PSBoundParameters
    if ($script:mockMode -eq 'HistoryReportFailure') {
        throw 'Synthetic history report failure.'
    }
    return [pscustomobject]@{ OutputPath = $OutputPath; RowCount = 0 }
}

function Test-Path {
    [CmdletBinding()]
    param([string]$LiteralPath, [string]$PathType)
    if ($LiteralPath -like '*\Inventory-Latest.json') {
        return $script:latestSnapshotExists
    }
    if ($PathType -eq 'Container') {
        return $script:historyDirectoryExists
    }
    return $false
}

function New-Item {
    [CmdletBinding()]
    param($ItemType, $Path, [switch]$Force)
    $script:callLog.Add('EnsureHistory')
    $script:historyDirectoryExists = $true
    return [pscustomobject]@{ FullName = $Path }
}

function Copy-Item {
    [CmdletBinding()]
    param($LiteralPath, $Destination, [switch]$Force)
    $script:callLog.Add('UpdateLatest')
    $script:capturedLatestPath = $Destination
    if ($script:mockMode -eq 'LatestUpdateFailure') {
        throw 'Synthetic latest update failure.'
    }
    $script:latestSnapshotExists = $true
}

function Reset-Mocks {
    $script:callLog.Clear()
    $script:mockMode = 'Success'
    $script:capturedInventoryParameters = $null
    $script:capturedReportParameters = $null
    $script:capturedSnapshotPath = $null
    $script:capturedLatestPath = $null
    $script:capturedHistoryReportParameters = $null
    $script:capturedPreviousSnapshot = $null
    $script:capturedCurrentSnapshot = $null
    $script:capturedSyncParameters = $null
}

$originalVaultScope = $env:WUG_VAULT_SCOPE
try {
    $env:WUG_VAULT_SCOPE = 'PriorScope'
    Reset-Mocks
    $result = Invoke-WUGInventoryScheduledRun `
        -SnmpCredentialName 'Fixture SNMP' `
        -DeviceId 42 `
        -Subnet '192.0.2.0/24' `
        -SnmpVersion V3 `
        -SnmpPort 1161 `
        -Timeout 4500 `
        -ClassificationByDeviceId @{ '42' = 'OT' } `
        -SkipGroups `
        -SkipNativeInventory `
        -VaultScope LocalMachine `
        -OutputPath 'C:\Fixture\Inventory' `
        -Offline

    Assert-Equal 'C:\Fixture\Inventory' $result.OutputPath 'The report result was not returned.'
    Assert-Equal 1 $result.InventoryCount 'The mock inventory was not passed to report generation.'
    Assert-Equal 'Connect,Collect,EnsureHistory,Snapshot,Export,UpdateLatest,Disconnect' `
        ($script:callLog -join ',') 'Baseline workflow call order was incorrect.'
    Assert-Equal 'Fixture SNMP' $script:capturedInventoryParameters.SnmpCredentialName 'SNMP credential name was not forwarded.'
    Assert-Equal 42 $script:capturedInventoryParameters.DeviceId[0] 'Device scope was not forwarded.'
    Assert-Equal '192.0.2.0/24' $script:capturedInventoryParameters.Subnet[0] 'Subnet scope was not forwarded.'
    Assert-Equal 'OT' $script:capturedInventoryParameters.ClassificationByDeviceId['42'] 'Classification was not forwarded.'
    Assert-True $script:capturedInventoryParameters.SkipGroups 'SkipGroups was not forwarded.'
    Assert-True $script:capturedInventoryParameters.SkipNativeInventory 'SkipNativeInventory was not forwarded.'
    Assert-Equal 'C:\Fixture\Inventory' $script:capturedReportParameters.OutputPath 'Output path was not forwarded.'
    Assert-True $script:capturedReportParameters.Offline 'Offline report option was not forwarded.'
    Assert-True $result.IsBaseline 'A first run was not identified as a baseline.'
    Assert-Equal $null $result.Comparison 'A first run incorrectly claimed inventory changes.'
    Assert-True ($script:capturedSnapshotPath -match '\\History\\Inventory-Snapshot-\d{8}T\d{13}Z\.json$') `
        'The baseline snapshot path did not use a UTC timestamp.'
    Assert-Equal 'C:\Fixture\Inventory\History\Inventory-Latest.json' $result.LatestSnapshotPath `
        'The latest snapshot path was incorrect.'
    Assert-Equal 'C:\Fixture\Inventory\History' $result.HistoryDirectory 'The history directory was incorrect.'
    Assert-Equal $null $result.HistoryReport 'A baseline must not produce a change report.'
    Assert-Equal $null $script:capturedHistoryReportParameters 'A baseline incorrectly requested a history comparison report.'
    Assert-Equal 'PriorScope' $env:WUG_VAULT_SCOPE 'Vault scope was not restored after success.'

    Reset-Mocks
    $result = Invoke-WUGInventoryScheduledRun -SnmpCredentialName 'Fixture SNMP' `
        -OutputPath 'C:\Fixture\Inventory' -SyncToAttributes -WhatIfAttributeSync `
        -AttributeNameMap @{ FirmwareVersion = 'Custom.Firmware' } `
        -ManuallyManagedAttributeNames @('Custom.Serial')
    Assert-Equal 'Connect,Collect,Snapshot,Import,Compare,HistoryReport,AttributeSync,Export,UpdateLatest,Disconnect' `
        ($script:callLog -join ',') 'Opt-in scheduled attribute sync did not run before reporting.'
    Assert-True $script:capturedSyncParameters.WhatIf 'The scheduled attribute dry-run was not forwarded.'
    Assert-Equal 'Custom.Firmware' $script:capturedSyncParameters.AttributeNameMap.FirmwareVersion `
        'The scheduled attribute mapping was not forwarded.'
    Assert-Equal 'Custom.Serial' $script:capturedSyncParameters.ManuallyManagedAttributeNames[0] `
        'The manually managed attribute list was not forwarded.'
    Assert-Equal 1 $result.AttributeSynchronization.Count 'Scheduled attribute sync results were not returned.'
    Assert-True ($script:capturedReportParameters.Inventory[0].DeviceId -eq 42) `
        'The scheduled inventory was not passed to reporting after synchronization.'
    Assert-True (-not ($script:capturedCurrentSnapshot.Records[0].PSObject.Properties['AttributeSynchronization'])) `
        'Synchronization state was included in the collected-inventory history snapshot.'

    Reset-Mocks
    $result = Invoke-WUGInventoryScheduledRun -SnmpCredentialName 'Fixture SNMP' `
        -OutputPath 'C:\Fixture\Inventory' -Offline
    Assert-Equal 'Connect,Collect,Snapshot,Import,Compare,HistoryReport,Export,UpdateLatest,Disconnect' `
        ($script:callLog -join ',') 'Subsequent workflow call order was incorrect.'
    Assert-True (-not $result.IsBaseline) 'A subsequent run was incorrectly identified as a baseline.'
    Assert-True ($null -ne $result.Comparison) 'The previous snapshot was not compared.'
    Assert-True ([object]::ReferenceEquals($script:previousSnapshot, $script:capturedPreviousSnapshot)) `
        'The latest snapshot was not used for comparison.'
    Assert-True ([object]::ReferenceEquals($script:capturedCurrentSnapshot, $result.Comparison.CurrentSnapshot)) `
        'The current snapshot was not compared.'
    Assert-Equal 'C:\Fixture\Inventory\History\Inventory-Latest.json' $script:capturedLatestPath `
        'Latest snapshot was not updated after comparison.'
    Assert-Equal $result.HistoryDirectory $script:capturedHistoryReportParameters.OutputPath `
        'The history report output was not directed to the history directory.'
    Assert-True $script:capturedHistoryReportParameters.Offline 'Offline mode was not forwarded to the history report.'

    Remove-Item -LiteralPath Env:WUG_VAULT_SCOPE -ErrorAction SilentlyContinue
    Reset-Mocks
    $null = Invoke-WUGInventoryScheduledRun -SnmpCredentialName 'Fixture SNMP' `
        -VaultScope LocalMachine -OutputPath 'C:\Fixture\Inventory'
    Assert-Equal $null (Get-Item Env:WUG_VAULT_SCOPE -ErrorAction SilentlyContinue) `
        'An unset vault scope was not cleared after the run.'
    $env:WUG_VAULT_SCOPE = 'PriorScope'

    Reset-Mocks
    $script:mockMode = 'InventoryFailure'
    $inventoryError = $null
    try {
        Invoke-WUGInventoryScheduledRun -SnmpCredentialName 'Fixture SNMP' -VaultScope LocalMachine `
            -OutputPath 'C:\Fixture\Inventory' | Out-Null
    }
    catch {
        $inventoryError = $_.Exception.Message
    }
    Assert-Equal 'Synthetic inventory failure.' $inventoryError 'Inventory error was not propagated.'
    Assert-Equal 'Connect,Collect,Disconnect' ($script:callLog -join ',') 'Cleanup did not run after inventory failure.'
    Assert-Equal 'PriorScope' $env:WUG_VAULT_SCOPE 'Vault scope was not restored after inventory failure.'

    Reset-Mocks
    $script:mockMode = 'ExportFailure'
    $exportError = $null
    try {
        Invoke-WUGInventoryScheduledRun -SnmpCredentialName 'Fixture SNMP' -VaultScope LocalMachine `
            -OutputPath 'C:\Fixture\Inventory' | Out-Null
    }
    catch {
        $exportError = $_.Exception.Message
    }
    Assert-Equal 'Synthetic report failure.' $exportError 'Report error was not propagated.'
    Assert-Equal 'Connect,Collect,Snapshot,Import,Compare,HistoryReport,Export,Disconnect' `
        ($script:callLog -join ',') 'Cleanup did not run after report failure.'
    Assert-Equal 'PriorScope' $env:WUG_VAULT_SCOPE 'Vault scope was not restored after report failure.'
    Assert-True (-not ($script:callLog -contains 'UpdateLatest')) 'Latest snapshot advanced after report failure.'

    Reset-Mocks
    $script:mockMode = 'CompareFailure'
    $comparisonError = $null
    try {
        Invoke-WUGInventoryScheduledRun -SnmpCredentialName 'Fixture SNMP' -VaultScope LocalMachine `
            -OutputPath 'C:\Fixture\Inventory' | Out-Null
    }
    catch {
        $comparisonError = $_.Exception.Message
    }
    Assert-Equal 'Synthetic comparison failure.' $comparisonError 'Comparison error was not propagated.'
    Assert-Equal 'Connect,Collect,Snapshot,Import,Compare,Disconnect' ($script:callLog -join ',') `
        'Latest snapshot was updated after a failed comparison.'
    Assert-True ($script:capturedSnapshotPath -match '\\History\\Inventory-Snapshot-\d{8}T\d{13}Z\.json$') `
        'The failed comparison run was not archived.'
    Assert-Equal $null $script:capturedHistoryReportParameters 'History report ran after a failed comparison.'

    Reset-Mocks
    $script:mockMode = 'HistoryReportFailure'
    $historyReportError = $null
    try {
        Invoke-WUGInventoryScheduledRun -SnmpCredentialName 'Fixture SNMP' `
            -OutputPath 'C:\Fixture\Inventory' | Out-Null
    }
    catch {
        $historyReportError = $_.Exception.Message
    }
    Assert-Equal 'Synthetic history report failure.' $historyReportError 'History report error was not propagated.'
    Assert-Equal 'Connect,Collect,Snapshot,Import,Compare,HistoryReport,Disconnect' `
        ($script:callLog -join ',') 'Cleanup did not run after history report failure.'
    Assert-True (-not ($script:callLog -contains 'UpdateLatest')) 'Latest snapshot advanced after history report failure.'

    Reset-Mocks
    $script:mockMode = 'ConnectFailure'
    $connectError = $null
    try {
        Invoke-WUGInventoryScheduledRun -SnmpCredentialName 'Fixture SNMP' -VaultScope LocalMachine `
            -OutputPath 'C:\Fixture\Inventory' | Out-Null
    }
    catch {
        $connectError = $_.Exception.Message
    }
    Assert-Equal 'Synthetic connection failure.' $connectError 'Connection error was not propagated.'
    Assert-Equal 'Connect,Disconnect' ($script:callLog -join ',') 'Cleanup did not run after connection failure.'
    Assert-Equal 'PriorScope' $env:WUG_VAULT_SCOPE 'Vault scope was not restored after connection failure.'

    'All scheduled inventory run tests passed.'
}
finally {
    $env:WUG_VAULT_SCOPE = $originalVaultScope
}
