$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$root = Split-Path $PSScriptRoot -Parent
$attributesScript = Join-Path $root 'discovery\Setup-WindowsAttributes-Discovery.ps1'
$diskScript = Join-Path $root 'discovery\Setup-WindowsDiskIO-Discovery.ps1'
$global:WUGBearerHeaders = @{ Authorization = 'mock' }
$global:WhatsUpServerBaseURI = 'https://mock.invalid'
$credential = New-Object PSCredential('mock', (ConvertTo-SecureString 'mock' -AsPlainText -Force))

function global:Get-WUGDevice {
    [CmdletBinding()]
    param([string]$SearchValue, [int[]]$DeviceId)
    if ($global:searchFailure) { throw 'lookup failed' }
    if ($DeviceId) { return @($global:mockDevices | Where-Object { $_.id -in $DeviceId }) }
    @($global:mockDevices | Where-Object { $_.networkAddress -eq $SearchValue -or $_.hostName -eq $SearchValue })
}
function global:Get-WmiObject {
    [CmdletBinding()]
    param([string]$Class, [string]$ComputerName, [PSCredential]$Credential)
    $global:scans += $ComputerName
    if ($ComputerName -eq $global:failedHost) { throw 'scan failed' }
    if ($Class -like 'Win32_PerfFormattedData*') {
        [pscustomobject]@{ Name = 'C:'; DiskReadsPersec = 1 }
    }
    else { [pscustomobject]@{ Caption = "OS-$ComputerName" } }
}
function global:Set-WUGDeviceAttribute {
    [CmdletBinding(SupportsShouldProcess)]
    param([int]$DeviceId, [string]$Name, [string]$Value)
    $global:writes += "$DeviceId|$Name|$Value"
    if (-not $global:staleRead) { $global:values["$DeviceId|$Name"] = $Value }
}
function global:Get-WUGDeviceAttribute {
    [CmdletBinding()]
    param([int]$DeviceId, [string[]]$Names)
    $key = "$DeviceId|$($Names[0])"
    if ($global:values.ContainsKey($key)) {
        [pscustomobject]@{ name = $Names[0]; value = $global:values[$key] }
    }
}
function global:Get-WUGDeviceCredential {
    [CmdletBinding()]
    param([string]$DeviceId, [string]$Type)
    if (-not $global:missingCredential) { [pscustomobject]@{ id = 42; type = 'windows' } }
}
function global:Get-WUGPerformanceMonitor {
    [CmdletBinding()]
    param([string]$Search, [string]$View, [int]$DeviceId, [string]$MonitorTypeId)
    if ($DeviceId) {
        @($global:assignments | Where-Object {
            $_.DeviceId -eq $DeviceId -and (-not $MonitorTypeId -or $_.MonitorTypeId -eq $MonitorTypeId)
        })
    }
    else { @($global:monitors | Where-Object { $_.Name -like "*$Search*" }) }
}
function global:Add-WUGPerformanceMonitor {
    [CmdletBinding(SupportsShouldProcess)]
    param($Type, $Name, $WmiFormattedRelativePath, $WmiFormattedPropertyName,
        $WmiFormattedDisplayname, $WmiFormattedInstanceName, $WmiFormattedTimeout)
    $global:writes += "create|$Name"
    $bags = @(
        @{ name = 'WMI:Counter-RelativePath'; value = $WmiFormattedRelativePath },
        @{ name = 'WMI:Counter-PropertyName'; value = $WmiFormattedPropertyName },
        @{ name = 'WMI:Counter-Displayname'; value = $WmiFormattedDisplayname },
        @{ name = 'WMI:Counter-InstanceName'; value = $WmiFormattedInstanceName },
        @{ name = 'WMI:Counter-Timeout'; value = "$WmiFormattedTimeout" },
        @{ name = 'Device:Address'; value = '' }
    )
    $global:monitors += [pscustomobject]@{
        Name = $Name; Id = 100; ClassId = 'fa070b5c-9a2b-4f60-ade7-c2200e102033'; PropertyBags = $bags
    }
}
function global:Add-WUGPerformanceMonitorToDevice {
    [CmdletBinding(SupportsShouldProcess)]
    param([int]$DeviceId, [int]$MonitorId, [int]$PollingIntervalMinutes, $Enabled)
    $global:writes += "assign|$DeviceId|$MonitorId"
    if (-not $global:staleRead) {
        $global:assignments += [pscustomobject]@{
            DeviceId = $DeviceId; MonitorTypeId = $MonitorId; Enabled = $true; PollingIntervalMin = $PollingIntervalMinutes
        }
    }
}
function Reset-Mocks {
    $global:mockDevices = @(
        [pscustomobject]@{ id = 1; networkAddress = 'host-a'; hostName = 'alias-a'; displayName = 'same name' },
        [pscustomobject]@{ id = 2; networkAddress = 'host-b'; hostName = 'alias-b'; displayName = 'same name' }
    )
    $global:writes = @()
    $global:scans = @()
    $global:values = @{}
    $global:failedHost = ''
    $global:staleRead = $false
    $global:searchFailure = $false
    $global:missingCredential = $false
    $global:monitors = @()
    $global:assignments = @()
}
function Run-Attributes([string[]]$Targets) {
    & $attributesScript -Target $Targets -Credential $credential -IncludeAttribute OSName `
        -Action PushToWUG -RequireCompletePush -NonInteractive -OutputPath $PSScriptRoot
}
function Run-Disk([string[]]$Targets) {
    & $diskScript -Target $Targets -Credential $credential -IncludeCounter DiskReadsPersec `
        -Action PushToWUG -RequireCompletePush -NonInteractive -OutputPath $PSScriptRoot
}
function Expect-Failure([scriptblock]$Action, [string]$Label) {
    $failed = $false
    try { & $Action } catch { $failed = $true }
    if (-not $failed) { throw "Expected failure: $Label" }
}
function Assert-NoWrites([string]$Label) {
    if ($global:writes.Count -ne 0) { throw "Unexpected write: $Label" }
}

Reset-Mocks
Run-Attributes @('host-a', 'host-b')
if ($global:writes.Count -ne 4 -or
    $global:values['1|Windows.OSName'] -ne 'OS-host-a' -or
    $global:values['2|Windows.OSName'] -ne 'OS-host-b') {
    throw 'Successful push did not preserve device identity and values.'
}

Reset-Mocks
Expect-Failure { Run-Attributes @('host-a', 'missing') } 'missing target'
Assert-NoWrites 'missing target'
Reset-Mocks
$global:mockDevices += [pscustomobject]@{ id = 3; networkAddress = 'host-a' }
Expect-Failure { Run-Attributes @('host-a') } 'ambiguous address'
Assert-NoWrites 'ambiguous address'
Reset-Mocks
Expect-Failure { Run-Attributes @('alias-a') } 'hostname-only match'
Assert-NoWrites 'hostname-only match'
Reset-Mocks
$global:mockDevices[1].id = 1
Expect-Failure { Run-Attributes @('host-a', 'host-b') } 'duplicate device ID'
Assert-NoWrites 'duplicate device ID'
Reset-Mocks
$global:searchFailure = $true
Expect-Failure { Run-Attributes @('host-a') } 'lookup failure'
Assert-NoWrites 'lookup failure'
Reset-Mocks
$global:failedHost = 'host-b'
Expect-Failure { Run-Attributes @('host-a', 'host-b') } 'partial scan'
Assert-NoWrites 'partial scan'
Reset-Mocks
$global:staleRead = $true
Expect-Failure { Run-Attributes @('host-a') } 'attribute readback'
if ($global:writes.Count -ne 1) { throw 'Failed readback should stop subsequent writes.' }

Reset-Mocks
Run-Disk @('host-a', 'host-b')
if ($global:writes.Count -ne 3 -or $global:assignments.Count -ne 2 -or
    $global:writes[0] -notlike 'create|*') { throw 'Disk push did not create first and assign both devices.' }
$global:writes = @()
Run-Disk @('host-a', 'host-b')
Assert-NoWrites 'idempotent disk push'
Reset-Mocks
Expect-Failure { Run-Disk @('host-a', 'missing') } 'disk missing target'
Assert-NoWrites 'disk missing target'
Reset-Mocks
$global:mockDevices += [pscustomobject]@{ id = 3; networkAddress = 'host-a' }
Expect-Failure { Run-Disk @('host-a') } 'disk ambiguous target'
Assert-NoWrites 'disk ambiguous target'
Reset-Mocks
$global:mockDevices[1].id = 1
Expect-Failure { Run-Disk @('host-a', 'host-b') } 'disk duplicate ID'
Assert-NoWrites 'disk duplicate ID'
Reset-Mocks
$global:failedHost = 'host-b'
Expect-Failure { Run-Disk @('host-a', 'host-b') } 'disk partial scan'
Assert-NoWrites 'disk partial scan'
Reset-Mocks
$global:missingCredential = $true
Expect-Failure { Run-Disk @('host-a') } 'missing WUG Windows credential'
Assert-NoWrites 'missing WUG Windows credential'
Reset-Mocks
Run-Disk @('host-a')
$global:writes = @()
$global:monitors[0].PropertyBags[1].value = 'wrong'
Expect-Failure { Run-Disk @('host-a') } 'conflicting library definition'
Assert-NoWrites 'conflicting library definition'
Reset-Mocks
Run-Disk @('host-a')
$global:writes = @()
$global:assignments[0].Enabled = $false
Expect-Failure { Run-Disk @('host-a') } 'disabled assignment'
Assert-NoWrites 'disabled assignment'
Reset-Mocks
$global:staleRead = $true
Expect-Failure { Run-Disk @('host-a') } 'assignment readback'
if ($global:writes.Count -ne 2) { throw 'Disk assignment readback should fail after assignment.' }
Reset-Mocks
& $attributesScript -DeviceId 1 -Credential $credential -IncludeAttribute OSName `
    -Action PushToWUG -NonInteractive -OutputPath $PSScriptRoot
if ($global:writes.Count -ne 2) { throw 'Legacy attribute push did not write.' }
Reset-Mocks
& $diskScript -DeviceId 1 -Credential $credential -IncludeCounter DiskReadsPersec `
    -Action PushToWUG -NonInteractive -OutputPath $PSScriptRoot
if ($global:writes.Count -ne 2) { throw 'Legacy disk push did not write.' }
Write-Output 'Windows strict push offline tests passed.'

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCA11x9V4fl9fpIa
# p8kwr2dJs1rhxxVgS6SKjryFki8xIaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCCO
# TkxpWl6ctgprd0qOx4xQNYA7gA84oFyHvaSlNd5ivTANBgkqhkiG9w0BAQEFAASC
# AgAkGwT7X2b9mv+2ZvJacIj3XpS6/mKtAMNQb5i6DrCgqGlUNINX1rWr02IellnI
# 563KtNEFAO3xDbjrz3RSu0BTDbtlgfXOrf3NvusLfCRm/ZusboaWAvF5ul97HY6g
# 2MogbcmmycjmXZ7XYTS1n7NJvhdFZQwiCdFv8nPbrfBXMV37Do2l9bYNurQoFW1r
# gv+tjEOO1iVutHU9a07N7VdT+i62n7Yx3PA9CKL1tg8ov5WP/Uen2Qe4fyXdwPOM
# 6uxJhdoZf7AjB0tlIhVG22HCeuszoy/YzK7qHBJn4lQlObJHGssvdmADAhI0pPYa
# qPL+YGJLZJnM0SdeK0TbKVwk+LHJlcvbcYQ9f4JuaBZ4Bxihkf9sRBR1RpQPS0s7
# IuGxeyuiKPjZ3XFzv+xOM32hYTf97+tWEppGvdXUn4+YKcLFikZp/Aogk3UrhV5X
# TYdn8FpuVafeWWkIuqA4sv2km+YkRKNx9/xOfk+LRMdo1502jPLq3R8ZZ9GuEygn
# t8pB0TKiQvM78us4EBmykP2IaHuTFwV9D7Muo8Llm6hQBls0px+EVMPjRHRta6rC
# ezxriylUANRrafWkNUyiDphwe/2KR0YYcf7upMK0Cgk3IpeIXZ1jiZjopuaz95ME
# nSyxRJQU41tlu8exM59uYU8Kyy5wVhyI3ZHRgl/fWPG016GCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjExMjMxODQ0MzJaMC8GCSqGSIb3DQEJBDEiBCDQCQZ9jB/q
# VdehsT8cW3J7yoHBRcYlEnW0rac/aW2C/zANBgkqhkiG9w0BAQEFAASCAgA1vLM0
# 5EY/mH5gpZeMp80ZJ+WOBgQHJ171g5c+z+GEIpQgAltjI/VJuubS0j6z33cgRIbF
# imavJoQ5TOSxSBbkbRQeVC8Iep9evdkPXTJVPBkL6b7mQT8mJPK8B7InXJ8i16pT
# ZVK72Nu/gJ5joYVPStxS1jy3e0ATB5QQl6H8YobVkKmcBOIkI6IHizs96OIMKqy6
# QGDASUwU6ZDFLBmAud/GLrhXKmcWp7iGHzUWhbOCfYOtqkTQZqmony8jn8/LKHwB
# tbvswoZ+z1jOHyQeg3llGBOzd8rCCMlyE1H3BVdnYnpc2GPF8udiIcQVOFwRHoYh
# 3UYQs9zzwmwmZbcVfXO1HRFYGTfMvuwpR5uoYs02dkle8F7B7pRzsKcnrGvhibsG
# J2FcBecGdBL/LkW7jSSKzEVddroZO4nulgB6Rpv3zDTAwd28oze3ua/Fk971hBx0
# 9QepOnffeywqmBq9nQhPy/giEX1e09B9llZ/LW1sM/TTHouRUhUMEputLrKT7aXR
# 3kOLmbewvZ65qD5+s4xd5LddH15wGY2+SW4JKqXGpUdYFRd1KMKbbeHI5ZbMnR3N
# RpoQeTG5EYWy18HrUG/BGwLoRrQdBkpTLyF2Fji2r9zv7UDysRU35JToYTqt0uu9
# 6QlqMN4ey+nqxHDkW//lwBqejzYpR3e2U9+Wsg==
# SIG # End signature block
