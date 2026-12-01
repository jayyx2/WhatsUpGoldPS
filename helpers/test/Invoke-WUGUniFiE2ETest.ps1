#requires -Version 5.1
<#
.SYNOPSIS
    Runs read-only UniFi Network and optional Protect end-to-end tests.
.DESCRIPTION
    Uses the existing discovery vault and real APIs. Validates inventory,
    monitor URLs, comparisons, numeric performance responses, redacted JSON
    export, and dashboard generation. Does not connect to or change WUG.
.PARAMETER Target
    UniFi OS console hostname or address.
.PARAMETER ApiPort
    Console HTTPS port.
.PARAMETER ApiPathPrefix
    Network Integration API prefix before /v1.
.PARAMETER IncludeProtect
    Include Protect device inventory and health monitors.
.PARAMETER UseSeparateProtectKey
    Use the separately vaulted Protect key instead of the Network key.
.PARAMETER MinNetworkDevices
    Minimum number of adopted Network devices expected.
.PARAMETER MinProtectDevices
    Minimum number of Protect devices expected when IncludeProtect is set.
.EXAMPLE
    .\Invoke-WUGUniFiE2ETest.ps1 -Target '192.0.2.10' -IncludeProtect
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Target,
    [ValidateRange(1, 65535)][int]$ApiPort = 443,
    [string]$ApiPathPrefix = '/proxy/network/integration',
    [switch]$IncludeProtect,
    [switch]$UseSeparateProtectKey,
    [ValidateRange(0, 100000)][int]$MinNetworkDevices = 0,
    [ValidateRange(0, 100000)][int]$MinProtectDevices = 0
)

$ErrorActionPreference = 'Stop'
if ($UseSeparateProtectKey -and -not $IncludeProtect) { throw 'UseSeparateProtectKey requires IncludeProtect.' }
if ($MinProtectDevices -gt 0 -and -not $IncludeProtect) { throw 'MinProtectDevices requires IncludeProtect.' }

$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
$discoveryDir = Join-Path (Split-Path $scriptDir -Parent) 'discovery'
. (Join-Path $discoveryDir 'DiscoveryHelpers.ps1')
. (Join-Path $discoveryDir 'DiscoveryProvider-UniFi.ps1')

$script:passed = 0
$script:failed = 0
function Invoke-UniFiE2ETest {
    param([string]$Name, [scriptblock]$Test)
    try {
        & $Test
        $script:passed++
        Write-Host "  [Pass] $Name" -ForegroundColor Green
    }
    catch {
        $script:failed++
        Write-Host "  [Fail] $Name`: $($_.Exception.Message)" -ForegroundColor Red
    }
}
function Assert-UniFiE2E {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw $Message }
}
function Get-UniFiE2EJsonValue {
    param([object]$Data, [string]$Path)
    if ($Path -notmatch '^\$\.([A-Za-z0-9_]+(\[[0-9]+\])?)(\.[A-Za-z0-9_]+(\[[0-9]+\])?)*$') {
        throw "Unsupported monitor JSON path: $Path"
    }
    $current = $Data
    foreach ($segment in $Path.Substring(2).Split('.')) {
        if ($segment -notmatch '^([A-Za-z0-9_]+)(?:\[([0-9]+)\])?$') { throw "Invalid JSON path segment: $segment" }
        $name = $Matches[1]
        $index = $Matches[2]
        if ($null -eq $current -or -not $current.PSObject.Properties[$name]) { return $null }
        $current = $current.$name
        if ($index -ne '') {
            $values = @($current | Where-Object { $null -ne $_ })
            if ([int]$index -ge $values.Count) { return $null }
            $current = $values[[int]$index]
        }
    }
    return $current
}

$networkKey = $null
$protectKey = $null
$plan = @()
$workDir = Join-Path $env:TEMP ("UniFiE2E_" + [guid]::NewGuid().ToString('N'))
if (Test-Path -LiteralPath $workDir) { throw 'The test output directory already exists.' }
[void](New-Item -ItemType Directory -Path $workDir -ErrorAction Stop)
try {
    Write-Host '=== UniFi read-only end-to-end tests ===' -ForegroundColor Cyan
    Invoke-UniFiE2ETest -Name 'Vault credentials and live discovery' -Test {
        $script:networkKey = Get-DiscoveryCredential -Name "UniFi.$Target.Token" -ErrorAction Stop
        if (-not $script:networkKey) { throw 'Network key is empty.' }
        $credential = @{ ApiToken = $script:networkKey }
        if ($UseSeparateProtectKey) {
            $script:protectKey = Get-DiscoveryCredential -Name "UniFi.$Target.Protect.Token" -ErrorAction Stop
            if (-not $script:protectKey) { throw 'Protect key is empty.' }
            $credential['ProtectApiToken'] = $script:protectKey
        }
        else { $script:protectKey = $script:networkKey }
        $script:plan = @(Invoke-Discovery -ProviderName UniFi -Target $Target -ApiPort $ApiPort `
            -Credential $credential -Options @{ ApiPathPrefix = $ApiPathPrefix; IncludeProtect = [bool]$IncludeProtect } `
            -IgnoreCertErrors $true)
        Assert-UniFiE2E ($script:plan.Count -gt 0) 'Discovery returned no plan.'
    }

    if ($plan.Count -gt 0) {
        Invoke-UniFiE2ETest -Name 'Inventory and monitor plan integrity' -Test {
            $carrier = $plan | Where-Object { $_.UniFiInventoryRows } | Select-Object -First 1
            Assert-UniFiE2E ($null -ne $carrier) 'Inventory carrier is missing.'
            $devices = @($carrier.UniFiAdoptedDevices | Where-Object { $null -ne $_ })
            $protectRows = @($carrier.UniFiInventoryRows | Where-Object { $_.Type -like 'Protect *' })
            Assert-UniFiE2E ($devices.Count -ge $MinNetworkDevices) "Network device count $($devices.Count) is below $MinNetworkDevices."
            Assert-UniFiE2E ($protectRows.Count -ge $MinProtectDevices) "Protect device count $($protectRows.Count) is below $MinProtectDevices."
            $duplicates = @($plan | Group-Object UniqueKey | Where-Object { $_.Count -gt 1 })
            Assert-UniFiE2E ($duplicates.Count -eq 0) "Plan contains $($duplicates.Count) duplicate unique keys."
            $duplicates = @($plan | Group-Object Name | Where-Object { $_.Count -gt 1 })
            Assert-UniFiE2E ($duplicates.Count -eq 0) "Plan contains $($duplicates.Count) duplicate monitor names."
            $protectMonitors = @($plan | Where-Object { $_.Tags -contains 'protect' })
            Assert-UniFiE2E ($protectMonitors.Count -eq $protectRows.Count) 'Protect inventory and health monitor counts differ.'
            Write-Host "    Network devices: $($devices.Count); Protect devices: $($protectRows.Count); plan items: $($plan.Count)"
        }

        Invoke-UniFiE2ETest -Name 'Live active monitor endpoints and comparisons' -Test {
            $active = @($plan | Where-Object ItemType -eq 'ActiveMonitor')
            Assert-UniFiE2E ($active.Count -gt 0) 'No active monitors were planned.'
            foreach ($item in $active) {
                $isProtect = $item.Tags -contains 'protect'
                $key = if ($isProtect) { $protectKey } else { $networkKey }
                Assert-UniFiE2E ($item.MonitorParams.RestApiCustomHeader -ceq "X-API-KEY: $key") 'Monitor has the wrong API key.'
                $uri = [uri]$item.MonitorParams.RestApiUrl
                Assert-UniFiE2E ($uri.Scheme -eq 'https' -and $uri.Host -eq $Target -and $uri.Port -eq $ApiPort) 'Active monitor targets an unexpected endpoint.'
                $response = Invoke-UniFiNetworkApi -Uri $item.MonitorParams.RestApiUrl -ApiKey $key
                $parsedComparisons = $item.MonitorParams.RestApiComparisonList | ConvertFrom-Json
                $comparisons = @($parsedComparisons | Where-Object { $null -ne $_ })
                if ($isProtect -or $item.Tags -contains 'device') {
                    Assert-UniFiE2E ($comparisons.Count -eq 1) 'Device monitor must have one state comparison.'
                    $deviceId = if ($isProtect) { $item.Attributes['UniFi.ProtectDeviceId'] } else { $item.Attributes['UniFi.AdoptedDeviceId'] }
                    Assert-UniFiE2E ([string]$response.id -eq [string]$deviceId) 'Health endpoint returned the wrong device.'
                }
                foreach ($comparison in $comparisons) {
                    Assert-UniFiE2E ($comparison.JsonPathQuery -eq "['state']" -and $comparison.ComparisonType -eq 3) 'Unexpected health comparison.'
                    $expected = if ($isProtect) { 'CONNECTED' } else { 'ONLINE' }
                    Assert-UniFiE2E ($comparison.CompareValue -eq $expected) 'Unexpected health comparison value.'
                    Assert-UniFiE2E (-not [string]::IsNullOrWhiteSpace([string]$response.state)) 'Health response is missing state.'
                }
            }
            Write-Host "    Validated $($active.Count) active endpoints."
        }

        Invoke-UniFiE2ETest -Name 'Live performance monitor URLs and numeric values' -Test {
            $carrier = $plan | Where-Object { $_.UniFiInventoryRows } | Select-Object -First 1
            $stateById = @{}
            foreach ($device in $carrier.UniFiAdoptedDevices) { $stateById[$device.ApiDeviceId] = $device.State }
            $perf = @($plan | Where-Object ItemType -eq 'PerformanceMonitor')
            $tested = 0
            $offline = 0
            foreach ($group in @($perf | Group-Object { $_.MonitorParams.RestApiUrl })) {
                $sample = $group.Group[0]
                $deviceId = [string]$sample.Attributes['UniFi.AdoptedDeviceId']
                $uri = [uri]$group.Name
                Assert-UniFiE2E ($uri.Scheme -eq 'https' -and $uri.Host -eq $Target -and $uri.Port -eq $ApiPort) 'Performance monitor targets an unexpected endpoint.'
                if ($deviceId -and $stateById.ContainsKey($deviceId) -and $stateById[$deviceId] -ne 'ONLINE') {
                    $offline += $group.Count
                    continue
                }
                $response = Invoke-UniFiNetworkApi -Uri $group.Name -ApiKey $networkKey
                foreach ($item in $group.Group) {
                    $value = Get-UniFiE2EJsonValue -Data $response -Path $item.MonitorParams.RestApiJsonPath
                    $number = 0.0
                    Assert-UniFiE2E ($null -ne $value -and [double]::TryParse([string]$value, [ref]$number)) `
                        "A performance endpoint returned no number at $($item.MonitorParams.RestApiJsonPath)."
                    $tested++
                }
            }
            Assert-UniFiE2E ($tested -gt 0) 'No performance monitor values were validated.'
            Write-Host "    Validated $tested values; skipped $offline metrics on offline devices."
        }

        Invoke-UniFiE2ETest -Name 'Setup JSON export and dashboard' -Test {
            $setup = Join-Path $discoveryDir 'Setup-UniFi-Discovery.ps1'
            $args = @{
                Target = $Target; ApiPort = $ApiPort; ApiPathPrefix = $ApiPathPrefix
                NonInteractive = $true; OutputPath = $workDir
                IncludeProtect = [bool]$IncludeProtect; UseSeparateProtectKey = [bool]$UseSeparateProtectKey
            }
            & $setup @args -Action ExportJSON 6>$null | Out-Null
            $jsonPath = Join-Path $workDir 'UniFi-Inventory.json'
            Assert-UniFiE2E (Test-Path -LiteralPath $jsonPath) 'JSON export was not generated.'
            $jsonText = [System.IO.File]::ReadAllText($jsonPath)
            Assert-UniFiE2E (-not $jsonText.Contains($networkKey) -and -not $jsonText.Contains($protectKey)) 'JSON export contains an API key.'
            $export = $jsonText | ConvertFrom-Json
            Assert-UniFiE2E (@($export.Inventory).Count -gt 0 -and @($export.MonitorPlan).Count -gt 0) 'JSON export is missing inventory or monitor plan.'
            if ($IncludeProtect -and $MinProtectDevices -gt 0) {
                Assert-UniFiE2E (@($export.Inventory | Where-Object { $_.Type -like 'Protect *' }).Count -ge $MinProtectDevices) 'JSON export is missing Protect inventory.'
            }
            & $setup @args -Action Dashboard 6>$null | Out-Null
            $dashboardPath = Join-Path $workDir 'UniFi-Inventory-Dashboard.html'
            Assert-UniFiE2E (Test-Path -LiteralPath $dashboardPath) 'Dashboard was not generated.'
            $html = [System.IO.File]::ReadAllText($dashboardPath)
            Assert-UniFiE2E ($html.Contains('UniFi Network Inventory and Insights')) 'Dashboard title is missing.'
            Assert-UniFiE2E (-not $html.Contains($networkKey) -and -not $html.Contains($protectKey)) 'Dashboard contains an API key.'
        }
    }
}
finally {
    $networkKey = $null
    $protectKey = $null
    $plan = @()
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction Stop
}

Write-Host "Results: $script:passed passed; $script:failed failed."
if ($script:failed -gt 0) { exit 1 }

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCA5z6P5glyqp1fh
# xPmJTdW8Af7UZ10H7bL/ZG2dcq6Pt6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDo
# xox+MTmR7sU5MHMLAZYdqX4wvMGsTMLC7WQW/1dKwDANBgkqhkiG9w0BAQEFAASC
# AgAW+yj6fAIE1lAvmtorSkYhb2lupyR0XNA2tqT2gVE/Yf5krL9PXGeJWf7mTikv
# OLrYrtg+zeAs+clEr5rIb5LdCVYdohocnFC0YMITblsJgUK2/EZjtyu+AL2Oa8/n
# K7wkCGf/7Uy4yI1Nsjca9vhHWEUH6HkYY6hvHiB8pcZ1a/uyHOverLyU/KwVCayH
# dtBLlc/d6NnZV6P+kFFxv8iYXSezZf670TzKCKzCbUVC/7szlMd+AbetVB1M6wI2
# u7bwVmqBtalv0fiyuXuQ4M+uRsAnM3kk021nCxc2uUumC7Kwu3RQsRDnblkWBE69
# ornLd3r9wuk0bHUfV+S+NfmUzs6ykic9lWxHzuIrF7qQUjx/8WWZ3qxzlQ89fFrH
# WtaLOgva5uLl76sYmSQQHI07wGk1F4Bf4ldUZZGenCLzJKxF8bSg70fCLe7Co1Ty
# Z7kbbY6Ve9om1b8+H3GUSgVWlQ8su+cBypkolia9Xm2ahp45euzeSVwzko/3OlmL
# PUsq3WrWMLySEvT7iHyI6/Rh+wfQIOrg68sbig9WKPrmsLcszgn/F5xcH/zMHFQb
# ZaaD0kWSBufyz+8Fe5tzchZqurmQXqvyGb2i9wfpCCk+3Po+LlBP8vKpyLz5Kbm4
# iY/fZlxJsX7mkErdadZYIIWCbbE5OsKlvlDoUKoI+0mCmaGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjExMjIwMTEyMzlaMC8GCSqGSIb3DQEJBDEiBCAM2pRGTGNQ
# njP6SjrJCGAwyxpJ4t8g+hHfoyfuOdXGdDANBgkqhkiG9w0BAQEFAASCAgBoZ4MC
# bPaWL0Odd01vc8IA2ndKkSOn3ee7ER8QpBSTY8jS2Pke+Cg8zJLmrlW4xxORgC9P
# 7o4XzJwIPmMrJ2F0iGRxV0bQFoC/bV3gI4QZBOjIP+iDoXmol8CJ5ZCLzWv1Fqaz
# iLPzIxT5zMSq11dD7hwJLzcs9HU9ZAZxrJslJ0awHKGIIBWPBYLiuJCxUEAzJRlg
# R+b7gen9KNcQY6lHiXxVjg01BXWVYSQPESa3MRN6XMpsBLTAd6L+GQIFFjsDRYt2
# iZfb6L+C7JojEiR1qqbfxvu6k9yRC5uhfukeAOW+iOqXvI8qpxdbzGrRS2dr7RCC
# f6E2sVMeAYrFrEc7N58r2PGP0CMrWKfSuSXioBrZbwU6EwpNze3s170cY9VLr6QT
# v75QDJV7nrD43tSAZvvtxm2lr1BP2loXKQjI6FPHoMagpNi0pyWRMl7ULM9DBB8b
# DtBOCX67MdhQS1VbslcNzppcjXA6cOuFGgnQiW1+ws4QHqNimCM9/C8sDMCidsEO
# vaD1X1RAcIPLejYRhOIJw4vKjoT0fAH5TtGcSJFw90F4TtIdOIZw/SH5ocqZYhVu
# PPbwXI0b5ny7IdhtYo4NP116D1GzG4JzgydCTLuWsBEBW2cASACoBqHora8Uc30F
# YM4mRHdqW9XBByBDk9VMsmHmSEWGe8p0pwQzYg==
# SIG # End signature block
