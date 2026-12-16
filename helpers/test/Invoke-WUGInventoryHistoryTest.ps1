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

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCvlQ1I0Jx3tecI
# wwOjtTXjVWfomZGPurfUOrpUdDHs+6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCC4
# fRDLokt2UlQLkyHnKxGLXZtPo7iC1j1XGeqohLEc2zANBgkqhkiG9w0BAQEFAASC
# AgCG+08Nq51FRD6Sf0yTPZ1M82x2mwSontVlUr3IYzU+DajDo49zsDF1FbIxLtxu
# PyZsXvZbRix+nwO90YbG+6D/rUzBZJtZsUu00vUrEdQX9VCTOlLPovMhT4XRLFUb
# esokSDFsGKs3iOhgvvN6E+CLHAakRUBkb/phu5ZTRMXSe8LN95WCaMdnAKYSKHbT
# n6OG7n0sbslO6MOtJV58c6w0dkrU8gLxMK/O1x8dMpi4WV+wMzak9lnNXk6UiC8V
# km33cqcVOOhmtJHjuHDAsFjlsrzUiBS2QwBXdVwLF3k1sLK0bDoOoml//pfei6iE
# SrbmKDDRCJ7liJw3xA0EWw1E/3VcrU7fWJDaJkiHZUgBDdOUFwYg/RNoYzbNfLEd
# GYeEz3YaJgnviGs/Dt48OlmF2rgz6dCsB4L/txWTvm53+jlQb4dnSiLbpXXXhmk1
# qiVhtr1REc6w61fGo99ObYFQ/5XsCZ8qEqu0fGt4OEIr2UJtj4LloAHDOir89zj0
# hNi+C3tU//oMc5nxLgsO3q+2ohpiOfxLqDexzzLB6a8M3k5O7G5OAkM86xhx+i4f
# HkZo/eVyIx4a1WtKkiAD/lT0RdN+CBjaUvFeFYETE91v8DE1BruVhv+cKNmv0uYW
# zXqj33iviZ8tHPcQgq74taL4brR93TW4TYfNyDCmG6gI3aGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTYxMjAyNDBaMC8GCSqGSIb3DQEJBDEiBCDkB0q9lBbS
# vwyQbPbmPq8d/x8W/qGEs1Dbst6NjIi7vTANBgkqhkiG9w0BAQEFAASCAgAOg8QZ
# p0jhzMvAZ+waiQVzd46M2q60o5stOBtqZvZoqPhXjqCeCG/Smodjc4IoncpeA9zs
# V80JGEZK96H6hlQUSUnnOxAfduaM4JQn2fdMZBUhS0MX9qwmBp6g6QD8gvCFJ8d5
# skMY3r2YQDmtfMprbid1hrNT3UUFrxH9kXzqYQNC8Hkm1VfD2C4w+YirTl1JJJJO
# 64B4/p7A0xAt4eG3m5OInbj4aZkJpZSf0TECefQAv8DSLQew+d4s9SiLBmQEukLT
# KaaITJBdEqlNmcavHwRAdKW+PippIIq6TPpsiU8Stt0LQ94YKXMRqctWWzQ2Wuwo
# t6bRFx4TU16JGRPaOy6o9ZfAk1xhUAVJT4pG+qKT07Z4lPol6qB9EDAwn/ozJBPx
# /cUvw/nhfMuJXB3dwRwHmBVEiMbIwjEQX0LR7p/ZCKOdL1atQPzxMvRkLTSI/jxj
# COZ1Udyjfwio7Ec4say2e+SLJnaLQTEOvlxA1jHYRiNcSgL6H2ta5X9witSsljsI
# bXDNmGLPWKc06PIgQVEPbW48jr/jQ/zIYAstGklbcFVXD814a0OXicSbhugNrcDU
# Mdyb9GrVzsaFEJVQDVviIKXT5Kj3goCNgEBMeqpXdFe5FS5i+HHqCbSez5luuET9
# 4qXgGMTMEZYfHcIiGczdg1Vx8hr5sZpVeQkEwA==
# SIG # End signature block
