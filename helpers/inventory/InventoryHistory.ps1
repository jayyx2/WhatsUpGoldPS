#requires -Version 5.1

function Get-WUGInventoryHistoryProperty {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$InputObject,
        [Parameter(Mandatory)][string]$Name
    )

    $property = $InputObject.PSObject.Properties[$Name]
    if ($property) {
        return $property.Value
    }

    return $null
}

function Get-WUGInventoryHistoryIdentity {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Record,
        [Parameter(Mandatory)][int]$Index
    )

    $deviceId = Get-WUGInventoryHistoryProperty -InputObject $Record -Name 'DeviceId'
    if ($null -ne $deviceId -and -not [string]::IsNullOrWhiteSpace([string]$deviceId)) {
        $value = ([string]$deviceId).Trim().ToLowerInvariant()
        return [pscustomobject]@{
            Key = "id:$value"
            Value = "DeviceId:$(([string]$deviceId).Trim())"
        }
    }

    $name = Get-WUGInventoryHistoryProperty -InputObject $Record -Name 'DeviceName'
    $address = Get-WUGInventoryHistoryProperty -InputObject $Record -Name 'IPAddress'
    if ([string]::IsNullOrWhiteSpace([string]$name) -or [string]::IsNullOrWhiteSpace([string]$address)) {
        throw "Inventory record at index $Index has no DeviceId and must have both DeviceName and IPAddress for identity."
    }

    $normalizedName = ([string]$name).Trim().ToLowerInvariant()
    $normalizedAddress = ([string]$address).Trim().ToLowerInvariant()
    return [pscustomobject]@{
        Key = "nameip:$($normalizedName.Length):$normalizedName$($normalizedAddress.Length):$normalizedAddress"
        Value = "DeviceName:$(([string]$name).Trim())|IPAddress:$(([string]$address).Trim())"
    }
}

function Assert-WUGInventoryHistoryRecords {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Records,
        [string]$Context = 'Inventory'
    )

    $seen = @{}
    for ($index = 0; $index -lt $Records.Count; $index++) {
        $record = $Records[$index]
        if ($null -eq $record -or $record -is [string] -or $record -is [ValueType] -or
            $record -is [System.Collections.IDictionary]) {
            throw "$Context record at index $index must be an object with inventory properties."
        }

        $identity = Get-WUGInventoryHistoryIdentity -Record $record -Index $index
        if ($seen.ContainsKey($identity.Key)) {
            throw "$Context contains duplicate device identity '$($identity.Value)' at record index $index."
        }
        $seen[$identity.Key] = $true
    }

    return $Records
}

function Export-WUGInventorySnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Inventory,
        [Parameter(Mandatory)][string]$Path
    )

    $records = @(Assert-WUGInventoryHistoryRecords -Records $Inventory -Context 'Inventory')
    $snapshot = [pscustomobject][ordered]@{
        SchemaVersion = 1
        ExportedAtUtc = [DateTime]::UtcNow.ToString('o')
        Records = @($records)
    }

    $json = ConvertTo-Json -InputObject $snapshot -Depth 100
    [System.IO.File]::WriteAllText($Path, $json, [System.Text.UTF8Encoding]::new($true))
    return $snapshot
}

function Import-WUGInventorySnapshot {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Path
    )

    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Inventory snapshot file does not exist: $Path"
    }

    $reader = New-Object System.IO.StreamReader($Path, [System.Text.Encoding]::UTF8, $true)
    try {
        $json = $reader.ReadToEnd()
    }
    finally {
        $reader.Dispose()
    }

    try {
        $snapshot = ConvertFrom-Json -InputObject $json -ErrorAction Stop
    }
    catch {
        throw "Inventory snapshot JSON is malformed: $($_.Exception.Message)"
    }

    if ($null -eq $snapshot -or $snapshot -is [array] -or
        $null -eq $snapshot.PSObject.Properties['SchemaVersion'] -or
        $null -eq $snapshot.PSObject.Properties['Records']) {
        throw 'Inventory snapshot must be an object containing SchemaVersion and Records.'
    }

    if ([int]$snapshot.SchemaVersion -ne 1) {
        throw "Unsupported inventory snapshot SchemaVersion '$($snapshot.SchemaVersion)'."
    }
    if ($snapshot.Records -isnot [array]) {
        throw 'Inventory snapshot Records must be an array.'
    }
    if ($null -ne $snapshot.PSObject.Properties['ExportedAtUtc'] -and
        -not [string]::IsNullOrWhiteSpace([string]$snapshot.ExportedAtUtc)) {
        $timestamp = [DateTime]::MinValue
        if (-not [DateTime]::TryParse([string]$snapshot.ExportedAtUtc, [ref]$timestamp)) {
            throw 'Inventory snapshot ExportedAtUtc must be a valid date and time.'
        }
    }

    $records = @(Assert-WUGInventoryHistoryRecords -Records @($snapshot.Records) -Context 'Snapshot')
    $snapshot.Records = @($records)
    return $snapshot
}

function ConvertTo-WUGInventoryHistoryCanonicalValue {
    [CmdletBinding()]
    param([AllowNull()]$Value)

    if ($null -eq $Value) {
        return $null
    }
    if ($Value -is [string] -or $Value -is [ValueType]) {
        return $Value
    }
    if ($Value -is [System.Collections.IDictionary]) {
        $canonical = [ordered]@{}
        foreach ($key in @($Value.Keys | Sort-Object)) {
            $canonical[[string]$key] = ConvertTo-WUGInventoryHistoryCanonicalValue -Value $Value[$key]
        }
        return $canonical
    }
    if ($Value -is [System.Collections.IEnumerable]) {
        $items = New-Object System.Collections.Generic.List[object]
        foreach ($item in $Value) {
            $items.Add((ConvertTo-WUGInventoryHistoryCanonicalValue -Value $item))
        }
        return ,$items.ToArray()
    }

    $canonicalObject = [ordered]@{}
    foreach ($property in @($Value.PSObject.Properties | Sort-Object -Property Name)) {
        $canonicalObject[$property.Name] = ConvertTo-WUGInventoryHistoryCanonicalValue -Value $property.Value
    }
    return $canonicalObject
}

function Get-WUGInventoryHistoryValueSignature {
    [CmdletBinding()]
    param([AllowNull()]$Value)

    $canonical = ConvertTo-WUGInventoryHistoryCanonicalValue -Value $Value
    return ConvertTo-Json -InputObject $canonical -Depth 100 -Compress
}

function Get-WUGInventoryHistoryComparableRecord {
    [CmdletBinding()]
    param([Parameter(Mandatory)]$Record)

    $ignoredProperties = @(
        'CollectedAt',
        'LastSuccessfulCollectionAt',
        'RawCollectedData',
        'SystemCollectionError',
        'EntityCollectionError'
    )
    $comparable = [ordered]@{}
    foreach ($property in $Record.PSObject.Properties) {
        if ($property.Name -in $ignoredProperties) {
            continue
        }

        if ($property.Name -eq 'Synchronization') {
            $syncRows = New-Object System.Collections.Generic.List[object]
            foreach ($sync in @($property.Value)) {
                if ($null -eq $sync) {
                    continue
                }
                $syncRow = [ordered]@{}
                foreach ($name in @(
                    'CollectedAttribute',
                    'CollectedValue',
                    'ExistingNativeValue',
                    'TargetNativeField',
                    'SynchronizationStatus',
                    'Verified',
                    'VerifiedNativeValue',
                    'Error'
                )) {
                    $valueProperty = $sync.PSObject.Properties[$name]
                    if ($valueProperty) {
                        $syncRow[$name] = $valueProperty.Value
                    }
                }
                $syncRows.Add([pscustomobject]$syncRow)
            }
            $comparable[$property.Name] = @($syncRows.ToArray())
            continue
        }

        $comparable[$property.Name] = $property.Value
    }

    return [pscustomobject]$comparable
}

function Compare-WUGInventorySnapshots {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$PreviousSnapshot,
        [Parameter(Mandatory)]$CurrentSnapshot
    )

    foreach ($entry in @(
        [pscustomobject]@{ Name = 'Previous'; Snapshot = $PreviousSnapshot },
        [pscustomobject]@{ Name = 'Current'; Snapshot = $CurrentSnapshot }
    )) {
        $snapshot = $entry.Snapshot
        if ($null -eq $snapshot -or $snapshot -is [array] -or
            $null -eq $snapshot.PSObject.Properties['SchemaVersion'] -or
            $null -eq $snapshot.PSObject.Properties['Records'] -or
            [int]$snapshot.SchemaVersion -ne 1 -or $snapshot.Records -isnot [array]) {
            throw "$($entry.Name) inventory snapshot is malformed or unsupported."
        }
        $null = Assert-WUGInventoryHistoryRecords -Records @($snapshot.Records) -Context "$($entry.Name) snapshot"
    }

    $previousByIdentity = @{}
    $currentByIdentity = @{}
    foreach ($record in @($PreviousSnapshot.Records)) {
        $identity = Get-WUGInventoryHistoryIdentity -Record $record -Index 0
        $previousByIdentity[$identity.Key] = [pscustomobject]@{ Identity = $identity; Record = $record }
    }
    foreach ($record in @($CurrentSnapshot.Records)) {
        $identity = Get-WUGInventoryHistoryIdentity -Record $record -Index 0
        $currentByIdentity[$identity.Key] = [pscustomobject]@{ Identity = $identity; Record = $record }
    }

    $added = New-Object System.Collections.Generic.List[object]
    $removed = New-Object System.Collections.Generic.List[object]
    $changed = New-Object System.Collections.Generic.List[object]

    foreach ($key in @($currentByIdentity.Keys | Sort-Object)) {
        $currentEntry = $currentByIdentity[$key]
        if (-not $previousByIdentity.ContainsKey($key)) {
            $added.Add($currentEntry.Record)
            continue
        }

        $previousEntry = $previousByIdentity[$key]
        $previousComparable = Get-WUGInventoryHistoryComparableRecord -Record $previousEntry.Record
        $currentComparable = Get-WUGInventoryHistoryComparableRecord -Record $currentEntry.Record
        $previousProperties = @{}
        $currentProperties = @{}
        foreach ($property in $previousComparable.PSObject.Properties) {
            $previousProperties[$property.Name] = $property.Value
        }
        foreach ($property in $currentComparable.PSObject.Properties) {
            $currentProperties[$property.Name] = $property.Value
        }
        $propertyNames = @(@($previousProperties.Keys) + @($currentProperties.Keys) | Sort-Object -Unique)
        $attributeChanges = New-Object System.Collections.Generic.List[object]
        foreach ($name in $propertyNames) {
            $previousPresent = $previousProperties.ContainsKey($name)
            $currentPresent = $currentProperties.ContainsKey($name)
            $previousValue = if ($previousPresent) { $previousProperties[$name] } else { $null }
            $currentValue = if ($currentPresent) { $currentProperties[$name] } else { $null }
            if ($previousPresent -ne $currentPresent -or
                (Get-WUGInventoryHistoryValueSignature -Value $previousValue) -cne
                (Get-WUGInventoryHistoryValueSignature -Value $currentValue)) {
                $attributeChanges.Add([pscustomobject][ordered]@{
                    Attribute = $name
                    PreviousPresent = $previousPresent
                    PreviousValue = $previousValue
                    CurrentPresent = $currentPresent
                    CurrentValue = $currentValue
                })
            }
        }

        if ($attributeChanges.Count -gt 0) {
            $changed.Add([pscustomobject][ordered]@{
                Identity = $currentEntry.Identity.Value
                PreviousDevice = $previousEntry.Record
                CurrentDevice = $currentEntry.Record
                ChangedAttributes = @($attributeChanges.ToArray())
            })
        }
    }

    foreach ($key in @($previousByIdentity.Keys | Sort-Object)) {
        if (-not $currentByIdentity.ContainsKey($key)) {
            $removed.Add($previousByIdentity[$key].Record)
        }
    }

    return [pscustomobject][ordered]@{
        PreviousExportedAtUtc = Get-WUGInventoryHistoryProperty -InputObject $PreviousSnapshot -Name 'ExportedAtUtc'
        CurrentExportedAtUtc = Get-WUGInventoryHistoryProperty -InputObject $CurrentSnapshot -Name 'ExportedAtUtc'
        AddedDevices = @($added.ToArray())
        RemovedDevices = @($removed.ToArray())
        ChangedDevices = @($changed.ToArray())
    }
}

function ConvertTo-WUGInventoryHistoryReportValue {
    [CmdletBinding()]
    param([AllowNull()]$Value)

    if ($null -eq $Value) {
        return ''
    }
    if ($Value -is [string]) {
        return $Value
    }
    if ($Value -is [ValueType]) {
        if ($Value -is [IFormattable]) {
            return $Value.ToString($null, [System.Globalization.CultureInfo]::InvariantCulture)
        }
        return [string]$Value
    }

    $canonical = ConvertTo-WUGInventoryHistoryCanonicalValue -Value $Value
    return ConvertTo-Json -InputObject $canonical -Depth 100 -Compress
}

function Export-WUGInventoryHistoryReport {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Comparison,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$OutputPath,
        [switch]$Offline
    )

    foreach ($name in @('AddedDevices', 'RemovedDevices', 'ChangedDevices')) {
        if ($null -eq $Comparison.PSObject.Properties[$name] -or $Comparison.$name -isnot [array]) {
            throw "Inventory history comparison must contain an array property named '$name'."
        }
    }

    if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop
    }

    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($device in @($Comparison.AddedDevices)) {
        $identity = Get-WUGInventoryHistoryIdentity -Record $device -Index 0
        $projected = Get-WUGInventoryHistoryComparableRecord -Record $device
        $rows.Add([pscustomobject][ordered]@{
            ChangeType = 'Added'
            Identity = $identity.Value
            DeviceId = Get-WUGInventoryHistoryProperty -InputObject $device -Name 'DeviceId'
            DeviceName = Get-WUGInventoryHistoryProperty -InputObject $device -Name 'DeviceName'
            IPAddress = Get-WUGInventoryHistoryProperty -InputObject $device -Name 'IPAddress'
            Attribute = 'Device'
            PreviousValue = ''
            CurrentValue = ConvertTo-WUGInventoryHistoryReportValue -Value $projected
        })
    }

    foreach ($device in @($Comparison.RemovedDevices)) {
        $identity = Get-WUGInventoryHistoryIdentity -Record $device -Index 0
        $projected = Get-WUGInventoryHistoryComparableRecord -Record $device
        $rows.Add([pscustomobject][ordered]@{
            ChangeType = 'Removed'
            Identity = $identity.Value
            DeviceId = Get-WUGInventoryHistoryProperty -InputObject $device -Name 'DeviceId'
            DeviceName = Get-WUGInventoryHistoryProperty -InputObject $device -Name 'DeviceName'
            IPAddress = Get-WUGInventoryHistoryProperty -InputObject $device -Name 'IPAddress'
            Attribute = 'Device'
            PreviousValue = ConvertTo-WUGInventoryHistoryReportValue -Value $projected
            CurrentValue = ''
        })
    }

    foreach ($deviceChange in @($Comparison.ChangedDevices)) {
        foreach ($attributeChange in @($deviceChange.ChangedAttributes)) {
            $device = $deviceChange.CurrentDevice
            $rows.Add([pscustomobject][ordered]@{
                ChangeType = 'Changed'
                Identity = $deviceChange.Identity
                DeviceId = Get-WUGInventoryHistoryProperty -InputObject $device -Name 'DeviceId'
                DeviceName = Get-WUGInventoryHistoryProperty -InputObject $device -Name 'DeviceName'
                IPAddress = Get-WUGInventoryHistoryProperty -InputObject $device -Name 'IPAddress'
                Attribute = $attributeChange.Attribute
                PreviousValue = if ($attributeChange.PreviousPresent) {
                    ConvertTo-WUGInventoryHistoryReportValue -Value $attributeChange.PreviousValue
                } else {
                    ''
                }
                CurrentValue = if ($attributeChange.CurrentPresent) {
                    ConvertTo-WUGInventoryHistoryReportValue -Value $attributeChange.CurrentValue
                } else {
                    ''
                }
            })
        }
    }

    $rows = @($rows.ToArray())
    $jsonReport = [pscustomobject][ordered]@{
        SchemaVersion = 1
        GeneratedAtUtc = [DateTime]::UtcNow.ToString('o')
        Summary = [pscustomobject][ordered]@{
            AddedDeviceCount = $Comparison.AddedDevices.Count
            RemovedDeviceCount = $Comparison.RemovedDevices.Count
            ChangedDeviceCount = $Comparison.ChangedDevices.Count
            ChangeRowCount = $rows.Count
        }
        Rows = @($rows)
    }

    $encoding = [System.Text.UTF8Encoding]::new($true)
    $jsonPath = Join-Path $OutputPath 'Inventory-History.json'
    $csvPath = Join-Path $OutputPath 'Inventory-History.csv'
    $htmlPath = Join-Path $OutputPath 'Inventory-History.html'
    [System.IO.File]::WriteAllText($jsonPath, (ConvertTo-Json -InputObject $jsonReport -Depth 100), $encoding)

    $csvColumns = [ordered]@{
        ChangeType = $null
        Identity = $null
        DeviceId = $null
        DeviceName = $null
        IPAddress = $null
        Attribute = $null
        PreviousValue = $null
        CurrentValue = $null
    }
    $headerRow = [pscustomobject]$csvColumns
    $csvLines = @($headerRow | ConvertTo-Csv -NoTypeInformation | Select-Object -First 1)
    if ($rows.Count -gt 0) {
        $csvLines += @($rows | ConvertTo-Csv -NoTypeInformation | Select-Object -Skip 1)
    }
    [System.IO.File]::WriteAllText(
        $csvPath,
        (($csvLines -join [Environment]::NewLine) + [Environment]::NewLine),
        $encoding
    )

    $dashboardRows = $rows
    if ($dashboardRows.Count -eq 0) {
        $dashboardRows = @([pscustomobject][ordered]@{
            ChangeType = 'No Changes'
            Identity = ''
            DeviceId = ''
            DeviceName = ''
            IPAddress = ''
            Attribute = ''
            PreviousValue = ''
            CurrentValue = ''
        })
    }

    $renderer = Join-Path $PSScriptRoot '..\reports\Export-DynamicDashboardHtml.ps1'
    if (-not (Get-Command -Name Export-DynamicDashboardHtml -ErrorAction SilentlyContinue)) {
        if (-not (Test-Path -LiteralPath $renderer -PathType Leaf)) {
            throw "Shared dashboard renderer not found: $renderer"
        }
        . $renderer
    }

    $dashboardParameters = @{
        Data = $dashboardRows
        OutputPath = $htmlPath
        ReportTitle = 'Inventory History Comparison'
        CardField = @('ChangeType')
        ExportPrefix = 'Inventory-History'
        ErrorAction = 'Stop'
    }
    if ($Offline) {
        $dashboardParameters.Offline = $true
    }
    $null = Export-DynamicDashboardHtml @dashboardParameters

    return [pscustomobject][ordered]@{
        JsonPath = $jsonPath
        CsvPath = $csvPath
        HtmlPath = $htmlPath
        RowCount = $rows.Count
        AddedDeviceCount = $Comparison.AddedDevices.Count
        RemovedDeviceCount = $Comparison.RemovedDevices.Count
        ChangedDeviceCount = $Comparison.ChangedDevices.Count
    }
}
