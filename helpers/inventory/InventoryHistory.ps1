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

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAgJHxeeP/RsBmp
# V1sr4eRzDUqCzrbcwrT9AHvnB6e8LqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAs
# J9Jr70CGttasHYQY5hxvX/asSBTCE/KGR86e6hGQCjANBgkqhkiG9w0BAQEFAASC
# AgDitzZTLMsNFzII3MXkwJSpPXtSDm6fnHpQYDX6qmnfKSgDelA5eJUc11bklYZ2
# qRdzYFMAVENoPIyYYY1IkbmViB1YyZ/9slFWA78xA8ZOAlF3MIGXxv2LV7inC4/O
# cqcSdkL57TqA0jKAMsdCV8rl/PIRwpu6XckpLBgKENDGlvazEy3mqd/i3BJmTBvc
# k9KlNBN+taa8+BRrBJQq7KaiPZ/aaw0U1dJewP02yCSFyHuc/OOVot2FXjNn8g3b
# 9K9aWPX7o3peXeb7kdFxW4RraTu6l/v2DFZskS6IqzBsa2QRvHFaF4CXzagVS1y4
# 2y3HX1CJwIZ+qXVp1j7zzBC+pZSK3bl+UdBa1Zv08pkPTyd9Tj92RhG3YFyyl1rM
# 3hMapiYhpm490+KQDQ+M3EYkFVCWi8nxM1v1b/oYSnxZh/h27Uikwqgd7Auv1xzk
# kQ+tdjGN687PIj26DYkuQz7Kxx/mC2cnHXd6dygaWxw9LT7h6a3M8rlxIlK5mpxc
# 3vs293/KKRGwfCdc7vCyXX+DGeM4C2YMLJiTigDRCZ/iAAPuikq+c9OVeR1KhZYi
# 6gp6fxjajrSkqYchQpHOGWXG8dKR/9Kq5nSH4ilgjc6qIwART4cohFzRHEyH8kS6
# hhEK2yMC4jCVHLnvHD7xkRraEzJWowjrh86XAo8ZdMdKuaGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTYxMjAyMjlaMC8GCSqGSIb3DQEJBDEiBCConmdR2ctQ
# WAw5DvtYY36huL5X306u13lkMe7A/S3QADANBgkqhkiG9w0BAQEFAASCAgClpnQj
# QDrENw+rN2lklaDk6DnsOBnqf93/OqG3Oo3T2ElGcQmKr6bkvuwttsOH+BykA7+Y
# O6BvY4NjT0ZlngdXdm8xeitJTQ5gTdv4UbiFQRmgFsS1ALWuGzA7MIi15rbc7prF
# rCv31DeSQfMH9nxpcyTa24joc3Z3LWz7O2jCaoSUNhfeh4RqOVNiyl5YVUY03CNA
# yboTTPAF9fw8Avn9UjZCR4a6zua5Z/9KXOOR/AQFmkth13oCApnH2rtUYxRiUx+Y
# eYp9CvFiGqraDwQ8pyBZ0IKPgwoQzXq1sOR+iS25njS+Z1MkH57LuE53GmGhfNX0
# S0s/yNRarVDMrWWWdj2oADJsZDOGPvhMNxvpd1r1vRglU3KidIiVf8O+Zp5zq9YS
# XDurKW8KcKMwlNtSjrA//GCePYfQO0c5HjFywUBWO+UkkJkfiPH5RYphBu4XP38o
# JYEnznjfNhGbS80utxhkFl4caP178BSmd3xeo0tnL+lmC9UJ06FYg5Z9FVYyS7w1
# 360tmzb4Yb7+T6HQIDifJaCHQoAx47XKPok5/HgHG260lrwvM8eJXroDWbDTeK8i
# Yvn7JT0UPQAWF8oHp6QojMjfWksEMI22ovyZ9pgXVcfWC/NY6KBXdpJMLKwBbx1d
# nIJoeAvliLOPR2iOFMBS4IeSTqGA8x9BL4tZrA==
# SIG # End signature block
