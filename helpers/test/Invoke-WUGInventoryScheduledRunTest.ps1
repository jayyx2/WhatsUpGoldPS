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

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDLMNAxUCAErCLF
# LujRjblznj39iqk5kWst89mUwARzsaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDG
# eiIzCyH66XhwC0LjZLCEr0c0ShW6/SffRUdcf9ntLzANBgkqhkiG9w0BAQEFAASC
# AgCmA+rwhPuaplw4+FEGr9qieSttm4sK6tX+EWqNgjr7yKNryFPEi7guMjUfxjSP
# PjqlAJ4vyjGKB3P4ITnfsOkBKDB12JzGfi54jW03Bk//zXO/gRhK7JUVq6YyQsO3
# Is3vWLyBA/w8exl1VH3bcrDJBV0rkWPO+1Qyk2Vqc61Cdd+HZ0NpSEJ8UfclNji2
# BCqc7TUfXOE7AXfIgVclHbOZsNXNHxkjXNAfyDVdiva1k73EABWCQyl8cgzoEyKD
# wHRgy1MYDiyXqeBw7p4eBPw4KxOv94DpWW1HQkzS2Z9iKch0xhjle6tLnyoe+YMy
# /4v+54vjwGHFpXncqcaVQTvj7P3dR88HeZkvBSKDmF1zD3QGBDk1eOOwlpj+aVtD
# XHYwglY8dLZPFQUu1n6srWAA5yI+2aQbAuZD2tMDYglMMjIKlUeUSwICoXY/0fow
# GuRxj6y0646rRvVrgA+C2Rh/ANRKFD1JOMdbvJUmChBnyoJjVD/SfKYKiBSdGAtv
# +3BX7v2lH8jn/z8WSEGrXB0pCURcPij/Mjs0jqKPWUQgT+r54GwwmzEf0R/Ry7xC
# K1kjNQBsNvoAVXef2fX+x2CVtF+yTY5ew5phxjDssIV7swVAkKtLqp9+yBl1jGWV
# pm0FwpcXgAbvOLLEqBQanLVZuk2dMAdPZ+j5JNW0GGcXhqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTYxMjAyNDNaMC8GCSqGSIb3DQEJBDEiBCAnm3HHunbl
# Crf9rTc9qCx/XPs8VH2cpCShfRJW7cAR3jANBgkqhkiG9w0BAQEFAASCAgB4I3My
# 6ekEet1UrpPAM7j5+R2Lpu1kSC0iJAiKHDmucY39tSj0/X23eC4SdO6WrxtewKEK
# cs7nLet+fD6ULLdMx6+EKpXWYQBlF2ymMWj6j+MBDZ9TOUHtqz6XaePD+udAVJbU
# zc535F8hMAHoHeuSI5lbRY9R6zLxXWcqJ75xVSW90+L9BvYfeMboKeF0SErhq7Pp
# JTW7HkOAE/hpyzmL/qDaEH/9k/4xxHz17bdDteWPphlkEPxrcqy8yCe+nxFUSklR
# gA+fGdyikzNvjTQ4OC/v07kApbGWq0LVOjeMnhIq7bpartPpUG9Tze7HlMqoiyL3
# 8ilYdIFW7LqPwJxNi6J6gIDmOtSbM+RlIQqjY3kQ+9vP7yu0UOfDzEDCuwlIjdXg
# RcNhzJBEKc/22bYjJRx0+b/QCDhjUNx0yKEHD5rES/khX/to5WbgwLOehOx7BiUQ
# 73pQ35r3MvMNGxSVXxniL6/43H2U2STmKatwwpgMRRBghTVFNTJ8y8RWi5UZQ+uV
# Y7cwS4DCcE16Zb/6MH2ooPC0RPYJeuRDrvVdbgBTEZTHvP7iqZtBUrAwwpKqVkE2
# r3YaynDGphItJbLGbBJb6NXv3HIXMAkHhq2NdqO3zfAf/YgH8TVfGNFv2OJXBlcU
# xMmifnBSCYjobeP6YarpSwNrycO2yC73NBcdAQ==
# SIG # End signature block
