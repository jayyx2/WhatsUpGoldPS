#requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot '..\inventory\InventoryHistory.ps1')

$script:AssertionCount = 0

function Assert-Equal {
    param($Expected, $Actual, [string]$Message = 'Values differ')
    $script:AssertionCount++
    if ($Expected -cne $Actual) {
        throw "$Message. Expected '$Expected', got '$Actual'."
    }
}

function Assert-Throws {
    param([scriptblock]$Action, [string]$Message)
    $script:AssertionCount++
    $threw = $false
    try {
        & $Action | Out-Null
    }
    catch {
        $threw = $true
    }
    if (-not $threw) {
        throw $Message
    }
}

$outputDirectory = Join-Path $env:TEMP ('WUGInventoryHistory-' + [guid]::NewGuid().ToString('N'))
$snapshotPath = Join-Path $outputDirectory 'inventory.json'
$malformedPath = Join-Path $outputDirectory 'malformed.json'
$reportDirectory = Join-Path $outputDirectory 'report'
$emptyReportDirectory = Join-Path $outputDirectory 'empty-report'
New-Item -ItemType Directory -Path $outputDirectory -Force | Out-Null

try {
    $previous = @(
        [pscustomobject][ordered]@{
            DeviceId = 101
            DeviceName = 'Core Router'
            IPAddress = '192.0.2.1'
            Model = 'R1'
            FirmwareVersion = '1.0'
            Components = @([pscustomobject]@{ Name = 'Chassis'; Model = 'R1' })
        }
        [pscustomobject][ordered]@{
            DeviceId = $null
            DeviceName = 'Edge Switch'
            IPAddress = '192.0.2.2'
            DeviceGroup = 'Edge'
        }
        [pscustomobject][ordered]@{
            DeviceId = 103
            DeviceName = 'Removed Device'
            IPAddress = '192.0.2.3'
        }
    )
    $current = @(
        [pscustomobject][ordered]@{
            DeviceId = 101
            DeviceName = 'Core Router'
            IPAddress = '192.0.2.1'
            Model = 'R2'
            FirmwareVersion = '1.0'
            Components = @([pscustomobject]@{ Model = 'R1'; Name = 'Chassis' })
        }
        [pscustomobject][ordered]@{
            DeviceId = $null
            DeviceName = 'edge switch'
            IPAddress = '192.0.2.2'
            DeviceGroup = 'Core'
        }
        [pscustomobject][ordered]@{
            DeviceId = 104
            DeviceName = 'New Device'
            IPAddress = '192.0.2.4'
        }
    )

    $exported = Export-WUGInventorySnapshot -Inventory $previous -Path $snapshotPath
    Assert-Equal 1 $exported.SchemaVersion 'Snapshot schema version'
    Assert-Equal 3 $exported.Records.Count 'Exported record count'
    $bytes = [System.IO.File]::ReadAllBytes($snapshotPath)
    Assert-Equal 239 $bytes[0] 'UTF-8 BOM first byte'
    Assert-Equal 187 $bytes[1] 'UTF-8 BOM second byte'
    Assert-Equal 191 $bytes[2] 'UTF-8 BOM third byte'

    $imported = Import-WUGInventorySnapshot -Path $snapshotPath
    Assert-Equal 'Core Router' $imported.Records[0].DeviceName 'Imported device'
    $comparison = Compare-WUGInventorySnapshots -PreviousSnapshot $imported -CurrentSnapshot ([pscustomobject]@{
        SchemaVersion = 1
        ExportedAtUtc = '2026-01-02T00:00:00Z'
        Records = $current
    })
    Assert-Equal 1 $comparison.AddedDevices.Count 'Added devices'
    Assert-Equal 1 $comparison.RemovedDevices.Count 'Removed devices'
    Assert-Equal 2 $comparison.ChangedDevices.Count 'Changed devices'
    Assert-Equal 1 @($comparison.ChangedDevices | Where-Object { $_.Identity -eq 'DeviceId:101' }).Count 'DeviceId identity match'
    $routerChange = @($comparison.ChangedDevices | Where-Object { $_.Identity -eq 'DeviceId:101' })[0]
    Assert-Equal 1 $routerChange.ChangedAttributes.Count 'Changed attribute count'
    Assert-Equal 'Model' $routerChange.ChangedAttributes[0].Attribute 'Changed attribute name'
    Assert-Equal 'R1' $routerChange.ChangedAttributes[0].PreviousValue 'Previous attribute value'
    Assert-Equal 'R2' $routerChange.ChangedAttributes[0].CurrentValue 'Current attribute value'
    Assert-Equal 1 @($comparison.ChangedDevices | Where-Object { $_.Identity -like 'DeviceName:*' }).Count 'Fallback name and IP identity'

    $reordered = [pscustomobject]@{
        SchemaVersion = 1
        Records = @([pscustomobject]@{
            DeviceId = 101
            DeviceName = 'Core Router'
            IPAddress = '192.0.2.1'
            Components = @([pscustomobject]@{ Model = 'R1'; Name = 'Chassis' })
            FirmwareVersion = '1.0'
            Model = 'R1'
        })
    }
    $same = Compare-WUGInventorySnapshots -PreviousSnapshot ([pscustomobject]@{ SchemaVersion = 1; Records = @($previous[0]) }) -CurrentSnapshot $reordered
    Assert-Equal 0 $same.ChangedDevices.Count 'Nested property order should not produce changes'

    $previousRun = [pscustomobject]@{
        SchemaVersion = 1
        Records = @([pscustomobject]@{
            DeviceId = 105
            DeviceName = 'Stable Device'
            IPAddress = '192.0.2.5'
            FirmwareVersion = '1.0'
            CollectedAt = '2026-01-01T00:00:00Z'
            LastSuccessfulCollectionAt = '2026-01-01T00:00:00Z'
            RawCollectedData = [pscustomobject]@{ CollectionTimestampUtc = '2026-01-01T00:00:00Z' }
            Synchronization = @([pscustomobject]@{
                CollectedAttribute = 'FirmwareVersion'
                SynchronizationStatus = 'Update Pending'
                LastSynchronizationTimestamp = '2026-01-01T00:00:00Z'
            })
        })
    }
    $nextRun = [pscustomobject]@{
        SchemaVersion = 1
        Records = @([pscustomobject]@{
            DeviceId = 105
            DeviceName = 'Stable Device'
            IPAddress = '192.0.2.5'
            FirmwareVersion = '1.0'
            CollectedAt = '2026-01-02T00:00:00Z'
            LastSuccessfulCollectionAt = '2026-01-02T00:00:00Z'
            RawCollectedData = [pscustomobject]@{ CollectionTimestampUtc = '2026-01-02T00:00:00Z' }
            Synchronization = @([pscustomobject]@{
                CollectedAttribute = 'FirmwareVersion'
                SynchronizationStatus = 'Update Pending'
                LastSynchronizationTimestamp = '2026-01-02T00:00:00Z'
            })
        })
    }
    $noInventoryChange = Compare-WUGInventorySnapshots -PreviousSnapshot $previousRun -CurrentSnapshot $nextRun
    Assert-Equal 0 $noInventoryChange.ChangedDevices.Count 'Collection and synchronization timestamps must not produce inventory changes'

    $report = Export-WUGInventoryHistoryReport -Comparison $comparison -OutputPath $reportDirectory -Offline
    Assert-Equal 5 $report.RowCount 'History report change row count'
    foreach ($path in @($report.JsonPath, $report.CsvPath, $report.HtmlPath)) {
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            throw "History report output was not generated: $path"
        }
    }
    $jsonReport = [System.IO.File]::ReadAllText($report.JsonPath) | ConvertFrom-Json
    Assert-Equal 5 $jsonReport.Rows.Count 'JSON history row count'
    $modelRow = @($jsonReport.Rows | Where-Object { $_.Attribute -eq 'Model' })[0]
    Assert-Equal 'R1' $modelRow.PreviousValue 'JSON previous value'
    Assert-Equal 'R2' $modelRow.CurrentValue 'JSON current value'
    Assert-Equal 5 @(Import-Csv -LiteralPath $report.CsvPath).Count 'CSV history row count'
    $csvModelRow = @(Import-Csv -LiteralPath $report.CsvPath | Where-Object { $_.Attribute -eq 'Model' })[0]
    Assert-Equal 'R1' $csvModelRow.PreviousValue 'CSV previous value'
    Assert-Equal 'R2' $csvModelRow.CurrentValue 'CSV current value'
    $dashboardHtml = [System.IO.File]::ReadAllText($report.HtmlPath)
    if ($dashboardHtml -notmatch 'Inventory History Comparison' -or
        $dashboardHtml -notmatch 'R1' -or $dashboardHtml -notmatch 'R2') {
        throw 'History dashboard does not contain the report title and changed values.'
    }

    $emptyReport = Export-WUGInventoryHistoryReport -Comparison $noInventoryChange -OutputPath $emptyReportDirectory -Offline
    Assert-Equal 0 $emptyReport.RowCount 'Empty history report row count'
    $emptyJsonReport = [System.IO.File]::ReadAllText($emptyReport.JsonPath) | ConvertFrom-Json
    Assert-Equal 0 $emptyJsonReport.Rows.Count 'Empty JSON history row count'
    Assert-Equal 0 @(Import-Csv -LiteralPath $emptyReport.CsvPath).Count 'Empty CSV history row count'
    $emptyDashboardHtml = [System.IO.File]::ReadAllText($emptyReport.HtmlPath)
    if ($emptyDashboardHtml -notmatch 'No Changes') {
        throw 'Empty history dashboard must clearly indicate that there are no changes.'
    }

    $duplicateRecords = @(
        [pscustomobject]@{ DeviceId = 7; DeviceName = 'First'; IPAddress = '192.0.2.7' }
        [pscustomobject]@{ DeviceId = '7'; DeviceName = 'Second'; IPAddress = '192.0.2.8' }
    )
    Assert-Throws { Export-WUGInventorySnapshot -Inventory $duplicateRecords -Path $snapshotPath } 'Duplicate DeviceId identities must be rejected'
    Assert-Throws {
        Compare-WUGInventorySnapshots -PreviousSnapshot ([pscustomobject]@{ SchemaVersion = 1; Records = $duplicateRecords }) `
            -CurrentSnapshot ([pscustomobject]@{ SchemaVersion = 1; Records = @() })
    } 'Duplicate snapshot identities must be rejected'

    $duplicateFallback = @(
        [pscustomobject]@{ DeviceName = 'Same'; IPAddress = '192.0.2.9' }
        [pscustomobject]@{ DeviceName = 'same'; IPAddress = '192.0.2.9' }
    )
    Assert-Throws { Export-WUGInventorySnapshot -Inventory $duplicateFallback -Path $snapshotPath } 'Duplicate fallback identities must be rejected'
    Assert-Throws {
        Export-WUGInventorySnapshot -Inventory @([pscustomobject]@{ DeviceName = 'No address' }) -Path $snapshotPath
    } 'Incomplete fallback identity must be rejected'

    [System.IO.File]::WriteAllText($malformedPath, '{invalid json', [System.Text.UTF8Encoding]::new($true))
    Assert-Throws { Import-WUGInventorySnapshot -Path $malformedPath } 'Malformed JSON must be rejected'
    [System.IO.File]::WriteAllText($malformedPath, '{"SchemaVersion":1,"Records":{}}', [System.Text.UTF8Encoding]::new($true))
    Assert-Throws { Import-WUGInventorySnapshot -Path $malformedPath } 'Non-array records must be rejected'
    [System.IO.File]::WriteAllText($malformedPath, '{"SchemaVersion":2,"Records":[]}', [System.Text.UTF8Encoding]::new($true))
    Assert-Throws { Import-WUGInventorySnapshot -Path $malformedPath } 'Unsupported schema versions must be rejected'
    [System.IO.File]::WriteAllText($malformedPath, '{"SchemaVersion":1,"Records":[{"DeviceName":"Missing address"}]}', [System.Text.UTF8Encoding]::new($true))
    Assert-Throws { Import-WUGInventorySnapshot -Path $malformedPath } 'Malformed records must be rejected'

    Write-Output "Inventory history tests passed ($script:AssertionCount assertions)."
}
finally {
    if (Test-Path -LiteralPath $outputDirectory) {
        Remove-Item -LiteralPath $outputDirectory -Recurse -Force
    }
}
