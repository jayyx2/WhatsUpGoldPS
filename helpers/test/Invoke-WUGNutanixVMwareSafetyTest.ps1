#requires -Version 5.1
$ErrorActionPreference = 'Stop'
$discovery = Join-Path (Split-Path $PSScriptRoot -Parent) 'discovery'
$password = ConvertTo-SecureString 'offline' -AsPlainText -Force
$global:offlineCredential = [PSCredential]::new('offline', $password)
$script:writes = 0

function Assert-StrictBlocked {
    param([scriptblock]$Run, [string]$Label, [string]$ExpectedReason)
    $blocked = $false
    try { & $Run 6>$null | Out-Null }
    catch {
        if ($_.Exception.Message -notmatch 'strict runner push is unavailable.*WUG was not changed') { throw }
        if ($ExpectedReason -and $_.Exception.Message -notmatch [regex]::Escape($ExpectedReason)) { throw }
        $blocked = $true
    }
    if (-not $blocked) { throw "$Label did not reject incomplete inventory." }
    if ($script:writes -ne 0) { throw "$Label attempted a WUG write." }
}

function Assert-LegacyPushSelected {
    param([scriptblock]$Run, [string]$Label)
    $selected = $false
    try { & $Run 6>$null | Out-Null }
    catch {
        if ($_.Exception.Message -ne 'Offline push selected.') { throw }
        $selected = $true
    }
    if (-not $selected) { throw "$Label did not select the legacy push path." }
    if ($script:writes -ne 0) { throw "$Label attempted a WUG write." }
}

function Assert-StrictPermitted {
    param([scriptblock]$Run, [string]$Label)
    $permitted = $false
    try { & $Run 6>$null | Out-Null }
    catch {
        if ($_.Exception.Message -ne 'Offline push selected.') { throw }
        $permitted = $true
    }
    if (-not $permitted) { throw "$Label did not pass complete inventory verification." }
    if ($script:writes -ne 0) { throw "$Label attempted a WUG write." }
}

function Assert-StrictActionRequired {
    param([scriptblock]$Run, [string]$Label)
    $blocked = $false
    try { & $Run 6>$null | Out-Null }
    catch {
        if ($_.Exception.Message -notmatch 'strict runner push is unavailable without an explicit action.*WUG was not changed') { throw }
        $blocked = $true
    }
    if (-not $blocked) { throw "$Label did not require an explicit action." }
    if ($script:writes -ne 0) { throw "$Label attempted a WUG write." }
}

foreach ($provider in @('Nutanix', 'VMware')) {
    $setup = Join-Path $discovery "Setup-$provider-Discovery.ps1"
    # Exercise the actual interactive menu with in-memory offline discovery mocks.
    $source = [IO.File]::ReadAllText($setup)
    $source = $source.Replace("`r`n", "`n")
    $scriptDirLine = '$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent'
    $source = $source.Replace($scriptDirLine, ('$scriptDir = ' + "'" + $discovery.Replace("'", "''") + "'"))
    if ($provider -eq 'Nutanix') {
        $source = $source.Replace('$wugPathRoot = Resolve-WUGPathRoot', '$wugPathRoot = $OutputPath')
    }
    $marker = ". (Join-Path `$scriptDir 'DiscoveryProvider-$provider.ps1')"
    if (-not $source.Contains($marker)) { throw "Provider load marker not found: $provider" }
    $credentialLine = if ($provider -eq 'Nutanix') { '$psCred = Resolve-DiscoveryCredential @credSplat' } else { '$VMwareCred = Resolve-DiscoveryCredential @credSplat' }
    if (-not $source.Contains($credentialLine)) { throw "Credential resolver line not found: $provider" }
    $replacementCredentialLine = if ($provider -eq 'Nutanix') { '$psCred = $global:offlineCredential' } else { '$VMwareCred = $global:offlineCredential' }
    $source = $source.Replace($credentialLine, $replacementCredentialLine)

    if ($provider -eq 'Nutanix') {
        $invokeStart = '$plan = Invoke-Discovery -ProviderName ''Nutanix'''
        $invokeEnd = '-IgnoreCertErrors ([bool]$IgnoreCertErrors)'
        $mockBlock = @'
$global:NutanixDiscoveryCompletenessByTarget = @{}
foreach ($testTarget in @($NutanixHosts)) {
    $global:NutanixDiscoveryCompletenessByTarget[$testTarget] = @{
        Target = $testTarget
        Complete = ($global:offlineProofScenario -notin @('Paging', 'ApiFailure'))
        PagingVerified = ($global:offlineProofScenario -ne 'Paging')
        FailedApiCalls = if ($global:offlineProofScenario -eq 'ApiFailure') { 1 } else { 0 }
        InventoryLists = @()
    }
}
if ($global:offlineProofScenario -eq 'MissingProof') { $global:NutanixDiscoveryCompletenessByTarget = $null }
$testTargets = @($NutanixHosts)
if ($global:offlineProofScenario -eq 'TargetCoverage' -and $testTargets.Count -gt 1) { $testTargets = @($testTargets | Select-Object -First 1) }
elseif ($global:offlineProofScenario -eq 'TargetCoverage') { $testTargets = @() }
$plan = @(
    foreach ($testTarget in $testTargets) {
        [pscustomobject]@{
            DeviceIP = $testTarget
            Attributes = @{ 'Nutanix.DeviceType' = 'Cluster'; 'Nutanix.ClusterName' = 'cluster'; 'Nutanix.ClusterIP' = '192.0.2.1' }
            ItemType = 'ActiveMonitor'
            Name = 'test'
            DeviceName = 'cluster'
        }
    }
)
'@
    }
    else {
        $invokeStart = '$plan = Invoke-Discovery -ProviderName ''VMware'''
        $invokeEnd = 'UseRestApi = $UseRestApi }'
        $mockBlock = @'
$global:VMwareDiscoveryCompletenessByTarget = @{}
$global:VMwareDiscoveryCompletenessByTarget[$VMwareServer] = @{
    Target = $VMwareServer
    Complete = ($global:offlineProofScenario -notin @('Paging', 'ApiFailure'))
    PagingVerified = ($global:offlineProofScenario -ne 'Paging')
    FailedApiCalls = if ($global:offlineProofScenario -eq 'ApiFailure') { 1 } else { 0 }
    InventoryLists = @()
}
if ($global:offlineProofScenario -eq 'MissingProof') { $global:VMwareDiscoveryCompletenessByTarget = $null }
$plan = @()
if ($global:offlineProofScenario -ne 'TargetCoverage') {
    $plan = @([pscustomobject]@{
        DeviceIP = $VMwareServer
        Attributes = @{ 'VMware.DeviceType' = 'vCenter'; 'VMware.vCenter' = 'vcenter.invalid' }
        ItemType = 'ActiveMonitor'
        Name = 'test'
    })
}
'@
    }
    $invokeStartIndex = $source.IndexOf($invokeStart)
    if ($invokeStartIndex -lt 0) { throw "Discovery invocation not found: $provider" }
    $invokeEndIndex = $source.IndexOf($invokeEnd, $invokeStartIndex)
    if ($invokeEndIndex -lt 0) { throw "Discovery invocation end not found: $provider" }
    $invokeEndIndex += $invokeEnd.Length
    $source = $source.Remove($invokeStartIndex, $invokeEndIndex - $invokeStartIndex).Insert($invokeStartIndex, $mockBlock.Trim())

    $mocks = @'
function Read-Host { return $global:offlineChoice }
function Connect-WUGServer { $script:writes++; throw 'Unexpected WUG connection.' }
function Invoke-RestMethod { $script:writes++; throw 'Unexpected network request.' }
'@
    $source = $source.Replace($marker, "$marker`r`n$mocks")
    $loop = 'foreach ($currentChoice in $actionsToRun) {'
    if (-not $source.Contains($loop)) { throw "Action loop not found: $provider" }
    $source = $source.Replace($loop, "if (`$actionsToRun -contains '1') { throw 'Offline push selected.' }`r`n$loop")
    $menuPrompt = '$choice = Read-Host -Prompt "Choice [1-7]"'
    if (-not $source.Contains($menuPrompt)) { throw "Interactive menu prompt not found: $provider" }
    $source = $source.Replace($menuPrompt, '$choice = $global:offlineChoice')
    $scriptBlock = [scriptblock]::Create($source)
    $argsForSetup = @{ Target = 'target.invalid'; ApiPort = 443; OutputPath = $PSScriptRoot; NonInteractive = $true }
    if ($provider -eq 'VMware') { $argsForSetup.UseRestApi = $true }
    foreach ($scenario in @('Paging', 'ApiFailure', 'MissingProof', 'TargetCoverage')) {
        $global:offlineProofScenario = $scenario
        $argsForSetup.Action = 'PushToWUG'
        $argsForSetup.RequireCompletePush = $true
        if ($provider -eq 'Nutanix' -and $scenario -eq 'TargetCoverage') {
            $argsForSetup.Target = @('target.invalid', 'target2.invalid')
        }
        else {
            $argsForSetup.Target = 'target.invalid'
        }
        $expectedReason = switch ($scenario) {
            'Paging' { 'inventory paging is not verified' }
            'ApiFailure' { 'required inventory API call(s) failed' }
            'MissingProof' { 'provider completeness proof is missing' }
            'TargetCoverage' { "no discovery items cover target" }
        }
        Assert-StrictBlocked { & $scriptBlock @argsForSetup } "$provider $scenario strict" $expectedReason
    }
    $global:offlineProofScenario = 'Complete'
    $argsForSetup.Target = 'target.invalid'
    foreach ($action in @('PushToWUG', 'DashboardAndPush')) {
        $argsForSetup.Action = $action
        Assert-StrictPermitted { & $scriptBlock @argsForSetup } "$provider $action complete strict"
    }
    $argsForSetup.Remove('RequireCompletePush')
    $argsForSetup.Remove('Action')
    $argsForSetup.Remove('NonInteractive')
    $argsForSetup.Target = 'target.invalid'
    $global:offlineProofScenario = 'Complete'
    foreach ($action in @('PushToWUG', 'DashboardAndPush')) {
        Assert-LegacyPushSelected { & $scriptBlock @argsForSetup -Action $action } "$provider $action"
    }
    foreach ($choice in @('1', '7')) {
        $global:offlineChoice = $choice
        Assert-LegacyPushSelected { & $scriptBlock @argsForSetup } "$provider interactive choice $choice"
    }
    Assert-StrictActionRequired { & $setup -RequireCompletePush } "$provider strict without action"
}
Write-Output 'Nutanix and VMware push guard tests passed offline.'

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAGXMCjYWwY3QOK
# CZBWG04ZKeA6BmGQLufgbbypI8ikTaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDj
# 1HwhmojSHAtGJZYBWVXY9O7dibHtDk6VvCmOXx/RmzANBgkqhkiG9w0BAQEFAASC
# AgB50NWKGZbajohwnYjeleu5aPI0t+AsmOpsNFfBOuq8Iqeli7jAkyhQDGkPUITe
# Z9Cfb5uXYQTXgajrlPbWfuqrSXudEl3viJHzKupTw5HpOV+KcAj1frx2cbu/Q8wO
# 2niN5FcKXRKk/Lhdl5Tr3f2EwgbV2p4c++a7PTIP50UWZfQsknWjn5zaeeiitKLn
# I4glQ/thYeZYecI8Fqe18FuJSGC2NwCjcF8yiIM8qN48CuQRFT7xQJ6zp/iJbPS3
# 24l019JZQAReWdrT6GqsktwVo0orB0RzH24eW3AfSG8A1vPB5WG5ZLx6LBEZQ3pZ
# 1sWLBb0dtAf5PVGzLcCIcBJLdqE1yM9bxLF1dGvXitmVEZJyieMsazF8+PG9zTDU
# g4NSQpYESAkPK/oPtIyi3hynFaHe9topLjqLb0jyAou6qTTSaSn/77z3wLIdtUHg
# ldTT9CRqUTY5rKZLmDwsjo4Toh+g67QhHXkxHWsUEIzX4JK95i9CUTn1ihHZk48d
# 8BBhZlmSJSWjDbAqRIj7H/pMpOWO/mrjLfUcwhzbPVb0ibTN+AWylu3Qbvh+5T0I
# A+sM3VvqToSAFxnJkGcAceTEIJHmVCi9QjlqXXw5+gCmifglnXtrMkwb9XxG8a+N
# vZQTeBOcsK26GHwASpvJdZc767FqS5F928qXjNFvqPJYPKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjIxNDQzMjhaMC8GCSqGSIb3DQEJBDEiBCABeYPNkPrk
# 8RymhoV61NwOaCnUeLEDnGIYtgvwQrf5wzANBgkqhkiG9w0BAQEFAASCAgC1TuPy
# wA0Pu9aNu2+3L8/dIePatOKJxjy+lmtIPfBkytxVgLDseUSDeVoGZe2UTZNNiA+c
# gmnhgZHrSIdYpZ2jyrqpsgVdCSTi9Ng88TVKb7QAz9445b9BD/dqdw+w8X4OmHob
# bbV6S7QV8oAD/pnlQGip8h/xic6iJxtOaDshJfmRZdU8iqnNrxBKOORyEbnYK48A
# FSi6C+pu4flx4enN11kHjDP4lWuu72bsHAZr3uOxmybG4rF6ql/dFfExm8CGKKB1
# eMEHnA73Iew2mfDWZ1pfsgPfgrhNEBYwi+perhyLcJ/t2W7pkNw26or/MIV/6MVu
# lMyNzbJGGAHhxl3ma9/fEIMRc2Cw3/LNhRRPhNp0ggRGdq98tPvtSs/cE6ljZ29c
# iFAx+6AOftoXYK+JCUQgYTqtyv9uEPECiQrm/uNh6QQ5Ajb81OQrwNpgC9V+G2Oa
# +DXXrYcWzC3Ckaz4JhU0ggaOTM4QMeJ09E5rqPmz313UjBW1rPYvYbrJpebZfJTf
# thQIQEOajAvXfPrfkSNonsJFOon/2TldBCgN07oCKycwtxGjv3WyTbl0ITMogISn
# +V0Ld0KOE3MEvSyNiwU6vR+AxRZy8IfXEYpQnWbOHmm0wA5JhkZG+VKPvUxv7qPc
# 0CSCtcBXCYPhi0g7WWmT9eo/kwzVqoMx4D3/ZA==
# SIG # End signature block
