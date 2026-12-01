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
        $invokeEnd = '-IgnoreCertErrors $true'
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
# MIImYwYJKoZIhvcNAQcCoIImVDCCJlACAQExCzAJBgUrDgMCGgUAMGkGCisGAQQB
# gjcCAQSgWzBZMDQGCisGAQQBgjcCAR4wJgIDAQAABBAfzDtgWUsITrck0sYpfvNR
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQUWhkGxrDHetMmc+qGHluvkBun
# kSSggh+aMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
# AQwFADBlMQswCQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYD
# VQQLExB3d3cuZGlnaWNlcnQuY29tMSQwIgYDVQQDExtEaWdpQ2VydCBBc3N1cmVk
# IElEIFJvb3QgQ0EwHhcNMjIwODAxMDAwMDAwWhcNMzExMTA5MjM1OTU5WjBiMQsw
# CQYDVQQGEwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cu
# ZGlnaWNlcnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3QgRzQw
# ggIiMA0GCSqGSIb3DQEBAQUAA4ICDwAwggIKAoICAQC/5pBzaN675F1KPDAiMGkz
# 7MKnJS7JIT3yithZwuEppz1Yq3aaza57G4QNxDAf8xukOBbrVsaXbR2rsnnyyhHS
# 5F/WBTxSD1Ifxp4VpX6+n6lXFllVcq9ok3DCsrp1mWpzMpTREEQQLt+C8weE5nQ7
# bXHiLQwb7iDVySAdYyktzuxeTsiT+CFhmzTrBcZe7FsavOvJz82sNEBfsXpm7nfI
# SKhmV1efVFiODCu3T6cw2Vbuyntd463JT17lNecxy9qTXtyOj4DatpGYQJB5w3jH
# trHEtWoYOAMQjdjUN6QuBX2I9YI+EJFwq1WCQTLX2wRzKm6RAXwhTNS8rhsDdV14
# Ztk6MUSaM0C/CNdaSaTC5qmgZ92kJ7yhTzm1EVgX9yRcRo9k98FpiHaYdj1ZXUJ2
# h4mXaXpI8OCiEhtmmnTK3kse5w5jrubU75KSOp493ADkRSWJtppEGSt+wJS00mFt
# 6zPZxd9LBADMfRyVw4/3IbKyEbe7f/LVjHAsQWCqsWMYRJUadmJ+9oCw++hkpjPR
# iQfhvbfmQ6QYuKZ3AeEPlAwhHbJUKSWJbOUOUlFHdL4mrLZBdd56rF+NP8m800ER
# ElvlEFDrMcXKchYiCd98THU/Y+whX8QgUWtvsauGi0/C1kVfnSD8oR7FwI+isX4K
# Jpn15GkvmB0t9dmpsh3lGwIDAQABo4IBOjCCATYwDwYDVR0TAQH/BAUwAwEB/zAd
# BgNVHQ4EFgQU7NfjgtJxXWRM3y5nP+e6mK4cD08wHwYDVR0jBBgwFoAUReuir/SS
# y4IxLVGLp6chnfNtyA8wDgYDVR0PAQH/BAQDAgGGMHkGCCsGAQUFBwEBBG0wazAk
# BggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMEMGCCsGAQUFBzAC
# hjdodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRBc3N1cmVkSURS
# b290Q0EuY3J0MEUGA1UdHwQ+MDwwOqA4oDaGNGh0dHA6Ly9jcmwzLmRpZ2ljZXJ0
# LmNvbS9EaWdpQ2VydEFzc3VyZWRJRFJvb3RDQS5jcmwwEQYDVR0gBAowCDAGBgRV
# HSAAMA0GCSqGSIb3DQEBDAUAA4IBAQBwoL9DXFXnOF+go3QbPbYW1/e/Vwe9mqyh
# hyzshV6pGrsi+IcaaVQi7aSId229GhT0E0p6Ly23OO/0/4C5+KH38nLeJLxSA8hO
# 0Cre+i1Wz/n096wwepqLsl7Uz9FDRJtDIeuWcqFItJnLnU+nBgMTdydE1Od/6Fmo
# 8L8vC6bp8jQ87PcDx4eo0kxAGTVGamlUsLihVo7spNU96LHc/RzY9HdaXFSMb++h
# UD38dglohJ9vytsgjTVgHAIDyyCwrFigDkBjxZgiwbJZ9VVrzyerbHbObyMt9H5x
# aiNrIv8SuFQtJ37YOtnwtoeW/VvRXKwYw02fc7cBqZ9Xql4o4rmUMIIGGjCCBAKg
# AwIBAgIQYh1tDFIBnjuQeRUgiSEcCjANBgkqhkiG9w0BAQwFADBWMQswCQYDVQQG
# EwJHQjEYMBYGA1UEChMPU2VjdGlnbyBMaW1pdGVkMS0wKwYDVQQDEyRTZWN0aWdv
# IFB1YmxpYyBDb2RlIFNpZ25pbmcgUm9vdCBSNDYwHhcNMjEwMzIyMDAwMDAwWhcN
# MzYwMzIxMjM1OTU5WjBUMQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2VjdGlnbyBM
# aW1pdGVkMSswKQYDVQQDEyJTZWN0aWdvIFB1YmxpYyBDb2RlIFNpZ25pbmcgQ0Eg
# UjM2MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEAmyudU/o1P45gBkNq
# wM/1f/bIU1MYyM7TbH78WAeVF3llMwsRHgBGRmxDeEDIArCS2VCoVk4Y/8j6stIk
# mYV5Gej4NgNjVQ4BYoDjGMwdjioXan1hlaGFt4Wk9vT0k2oWJMJjL9G//N523hAm
# 4jF4UjrW2pvv9+hdPX8tbbAfI3v0VdJiJPFy/7XwiunD7mBxNtecM6ytIdUlh08T
# 2z7mJEXZD9OWcJkZk5wDuf2q52PN43jc4T9OkoXZ0arWZVeffvMr/iiIROSCzKoD
# mWABDRzV/UiQ5vqsaeFaqQdzFf4ed8peNWh1OaZXnYvZQgWx/SXiJDRSAolRzZEZ
# quE6cbcH747FHncs/Kzcn0Ccv2jrOW+LPmnOyB+tAfiWu01TPhCr9VrkxsHC5qFN
# xaThTG5j4/Kc+ODD2dX/fmBECELcvzUHf9shoFvrn35XGf2RPaNTO2uSZ6n9otv7
# jElspkfK9qEATHZcodp+R4q2OIypxR//YEb3fkDn3UayWW9bAgMBAAGjggFkMIIB
# YDAfBgNVHSMEGDAWgBQy65Ka/zWWSC8oQEJwIDaRXBeF5jAdBgNVHQ4EFgQUDyrL
# IIcouOxvSK4rVKYpqhekzQwwDgYDVR0PAQH/BAQDAgGGMBIGA1UdEwEB/wQIMAYB
# Af8CAQAwEwYDVR0lBAwwCgYIKwYBBQUHAwMwGwYDVR0gBBQwEjAGBgRVHSAAMAgG
# BmeBDAEEATBLBgNVHR8ERDBCMECgPqA8hjpodHRwOi8vY3JsLnNlY3RpZ28uY29t
# L1NlY3RpZ29QdWJsaWNDb2RlU2lnbmluZ1Jvb3RSNDYuY3JsMHsGCCsGAQUFBwEB
# BG8wbTBGBggrBgEFBQcwAoY6aHR0cDovL2NydC5zZWN0aWdvLmNvbS9TZWN0aWdv
# UHVibGljQ29kZVNpZ25pbmdSb290UjQ2LnA3YzAjBggrBgEFBQcwAYYXaHR0cDov
# L29jc3Auc2VjdGlnby5jb20wDQYJKoZIhvcNAQEMBQADggIBAAb/guF3YzZue6EV
# IJsT/wT+mHVEYcNWlXHRkT+FoetAQLHI1uBy/YXKZDk8+Y1LoNqHrp22AKMGxQtg
# CivnDHFyAQ9GXTmlk7MjcgQbDCx6mn7yIawsppWkvfPkKaAQsiqaT9DnMWBHVNIa
# bGqgQSGTrQWo43MOfsPynhbz2Hyxf5XWKZpRvr3dMapandPfYgoZ8iDL2OR3sYzt
# gJrbG6VZ9DoTXFm1g0Rf97Aaen1l4c+w3DC+IkwFkvjFV3jS49ZSc4lShKK6BrPT
# JYs4NG1DGzmpToTnwoqZ8fAmi2XlZnuchC4NPSZaPATHvNIzt+z1PHo35D/f7j2p
# O1S8BCysQDHCbM5Mnomnq5aYcKCsdbh0czchOm8bkinLrYrKpii+Tk7pwL7TjRKL
# Xkomm5D1Umds++pip8wH2cQpf93at3VDcOK4N7EwoIJB0kak6pSzEu4I64U6gZs7
# tS/dGNSljf2OSSnRr7KWzq03zl8l75jy+hOds9TWSenLbjBQUGR96cFr6lEUfAIE
# HVC1L68Y1GGxx4/eRI82ut83axHMViw1+sVpbPxg51Tbnio1lB93079WPFnYaOvf
# GAA0e0zcfF/M9gXr+korwQTh2Prqooq2bYNMvUoUKD85gnJ+t0smrWrb8dee2CvY
# ZXD5laGtaAxOfy/VKNmwuWuAh9kcMIIGPjCCBKagAwIBAgIQB5zg5NEUf4XNOXPP
# di036zANBgkqhkiG9w0BAQwFADBUMQswCQYDVQQGEwJHQjEYMBYGA1UEChMPU2Vj
# dGlnbyBMaW1pdGVkMSswKQYDVQQDEyJTZWN0aWdvIFB1YmxpYyBDb2RlIFNpZ25p
# bmcgQ0EgUjM2MB4XDTI2MDIwOTAwMDAwMFoXDTI5MDQyMTIzNTk1OVowVTELMAkG
# A1UEBhMCVVMxFDASBgNVBAgMC0Nvbm5lY3RpY3V0MRcwFQYDVQQKDA5KYXNvbiBB
# bGJlcmlubzEXMBUGA1UEAwwOSmFzb24gQWxiZXJpbm8wggIiMA0GCSqGSIb3DQEB
# AQUAA4ICDwAwggIKAoICAQDzemjeAdcmFpCOW+UwY9yNFVf6XhE6x2+hGOARxsbf
# AKfnk/lqRKSchLUWD8RJjSS9wN/AZIO5sMzxN/9TSue9GQQrgY0gJ+JkgyICLl2Z
# 78gTvVtTkLOXeuzJSS1ABLn5dfLTq90k9Q3jvYEo0EgBOTapdEA8T55vdzmQaJ/h
# c9wphPs9zMAHtoeCnbUQJwqsDPv1e4gXW8PiTsaJacfu0VYxsj66ExDSBt6Xv4Sr
# z2+dNZX/LgQAAy3Y2a+YqfLyFm3/Oe2MNQbtdJ1SOx1t3hPApef/3da4mx5c080C
# 37bVvpPg2hbCmQQS+epeGAJSFUbKzohNZHR2GMeiBqxAPNPUe/k2QPQ8xqshYr/a
# piQGy+Hw8HrQ3siKvjs7c9S7xHcvEXHdCQWPieEtHgxBSAN19DfFXC3gMGmym/QI
# 7pSl8FHqgiS7ze/QifdFE2W9viPrWpo9HZ/iCjBLCeL+BoMe9rMRa/ful84qHbU4
# OS7n9sXevj4YWpjsRdqcfSzm4QSyxDMkbAh2SM1WThSrvQaR0B+7nxgfkmvNE5Yt
# P+ixMp/fmzGFotrbZ+pSzj04VzIkGqKEVKuqtrt/heEmj5cVRSyOziVTIWq+p1uo
# 6AbxC0yT5gDUjIw0kRQ3x0QnRm2bC/5HhCyTcvo2XLRelb8UBIxTPP22s7uqmIaw
# OwIDAQABo4IBiTCCAYUwHwYDVR0jBBgwFoAUDyrLIIcouOxvSK4rVKYpqhekzQww
# HQYDVR0OBBYEFOmBdKNA+QFYSh21aHK/BmkiAYmwMA4GA1UdDwEB/wQEAwIHgDAM
# BgNVHRMBAf8EAjAAMBMGA1UdJQQMMAoGCCsGAQUFBwMDMEoGA1UdIARDMEEwNQYM
# KwYBBAGyMQECAQMCMCUwIwYIKwYBBQUHAgEWF2h0dHBzOi8vc2VjdGlnby5jb20v
# Q1BTMAgGBmeBDAEEATBJBgNVHR8EQjBAMD6gPKA6hjhodHRwOi8vY3JsLnNlY3Rp
# Z28uY29tL1NlY3RpZ29QdWJsaWNDb2RlU2lnbmluZ0NBUjM2LmNybDB5BggrBgEF
# BQcBAQRtMGswRAYIKwYBBQUHMAKGOGh0dHA6Ly9jcnQuc2VjdGlnby5jb20vU2Vj
# dGlnb1B1YmxpY0NvZGVTaWduaW5nQ0FSMzYuY3J0MCMGCCsGAQUFBzABhhdodHRw
# Oi8vb2NzcC5zZWN0aWdvLmNvbTANBgkqhkiG9w0BAQwFAAOCAYEABCLJuMZznf7W
# TFaysIt3aAF7wsDgP0WEJxSQ+0f20kEbt8FxCuKPUiHn8ntfAf6uH4QZITQCbhL0
# 0ABn6m26caMNNyeT6w06dVjwlm1yl/Ds/bxliRcicURn7ZHc2eeyRNNLMpxDEvFw
# sCzvT99jMkfWfVEa6Yizyfa0I3xzG9QVHb2jWsqJpu2liwJw/l+45uqPLDU+QJ9X
# MBAKG+6G1gzOrF/d8KYcCTQSQLLR/Ts7Oi8CEjl+rCkuwipvTdyqfITlLntGRwLW
# XRZeqObtdsMvs84nhhCOdHypze+xXzShTlipUujicJQK3GxXoAeSvPS3BOYjUpmj
# N1TAdgA1dRRHIxkh8OJU4NVsfljADHZf+5273xcSfbrubTYk+eAdLPpWTvx87cF2
# EFHM3bBaJ96Y7Da7JPWZWpQYuUh5CLvheoO7VohL967VQKZiUZy5FK9l6tmuJ27J
# VAreIyrOVF+FdZ0l/DjPvgF6MlRjvok4+8/qZelxPRsP03eliiirMIIGtDCCBJyg
# AwIBAgIQDcesVwX/IZkuQEMiDDpJhjANBgkqhkiG9w0BAQsFADBiMQswCQYDVQQG
# EwJVUzEVMBMGA1UEChMMRGlnaUNlcnQgSW5jMRkwFwYDVQQLExB3d3cuZGlnaWNl
# cnQuY29tMSEwHwYDVQQDExhEaWdpQ2VydCBUcnVzdGVkIFJvb3QgRzQwHhcNMjUw
# NTA3MDAwMDAwWhcNMzgwMTE0MjM1OTU5WjBpMQswCQYDVQQGEwJVUzEXMBUGA1UE
# ChMORGlnaUNlcnQsIEluYy4xQTA/BgNVBAMTOERpZ2lDZXJ0IFRydXN0ZWQgRzQg
# VGltZVN0YW1waW5nIFJTQTQwOTYgU0hBMjU2IDIwMjUgQ0ExMIICIjANBgkqhkiG
# 9w0BAQEFAAOCAg8AMIICCgKCAgEAtHgx0wqYQXK+PEbAHKx126NGaHS0URedTa2N
# DZS1mZaDLFTtQ2oRjzUXMmxCqvkbsDpz4aH+qbxeLho8I6jY3xL1IusLopuW2qft
# JYJaDNs1+JH7Z+QdSKWM06qchUP+AbdJgMQB3h2DZ0Mal5kYp77jYMVQXSZH++0t
# rj6Ao+xh/AS7sQRuQL37QXbDhAktVJMQbzIBHYJBYgzWIjk8eDrYhXDEpKk7RdoX
# 0M980EpLtlrNyHw0Xm+nt5pnYJU3Gmq6bNMI1I7Gb5IBZK4ivbVCiZv7PNBYqHEp
# NVWC2ZQ8BbfnFRQVESYOszFI2Wv82wnJRfN20VRS3hpLgIR4hjzL0hpoYGk81coW
# J+KdPvMvaB0WkE/2qHxJ0ucS638ZxqU14lDnki7CcoKCz6eum5A19WZQHkqUJfdk
# DjHkccpL6uoG8pbF0LJAQQZxst7VvwDDjAmSFTUms+wV/FbWBqi7fTJnjq3hj0Xb
# Qcd8hjj/q8d6ylgxCZSKi17yVp2NL+cnT6Toy+rN+nM8M7LnLqCrO2JP3oW//1sf
# uZDKiDEb1AQ8es9Xr/u6bDTnYCTKIsDq1BtmXUqEG1NqzJKS4kOmxkYp2WyODi7v
# QTCBZtVFJfVZ3j7OgWmnhFr4yUozZtqgPrHRVHhGNKlYzyjlroPxul+bgIspzOwb
# tmsgY1MCAwEAAaOCAV0wggFZMBIGA1UdEwEB/wQIMAYBAf8CAQAwHQYDVR0OBBYE
# FO9vU0rp5AZ8esrikFb2L9RJ7MtOMB8GA1UdIwQYMBaAFOzX44LScV1kTN8uZz/n
# upiuHA9PMA4GA1UdDwEB/wQEAwIBhjATBgNVHSUEDDAKBggrBgEFBQcDCDB3Bggr
# BgEFBQcBAQRrMGkwJAYIKwYBBQUHMAGGGGh0dHA6Ly9vY3NwLmRpZ2ljZXJ0LmNv
# bTBBBggrBgEFBQcwAoY1aHR0cDovL2NhY2VydHMuZGlnaWNlcnQuY29tL0RpZ2lD
# ZXJ0VHJ1c3RlZFJvb3RHNC5jcnQwQwYDVR0fBDwwOjA4oDagNIYyaHR0cDovL2Ny
# bDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1c3RlZFJvb3RHNC5jcmwwIAYDVR0g
# BBkwFzAIBgZngQwBBAIwCwYJYIZIAYb9bAcBMA0GCSqGSIb3DQEBCwUAA4ICAQAX
# zvsWgBz+Bz0RdnEwvb4LyLU0pn/N0IfFiBowf0/Dm1wGc/Do7oVMY2mhXZXjDNJQ
# a8j00DNqhCT3t+s8G0iP5kvN2n7Jd2E4/iEIUBO41P5F448rSYJ59Ib61eoalhnd
# 6ywFLerycvZTAz40y8S4F3/a+Z1jEMK/DMm/axFSgoR8n6c3nuZB9BfBwAQYK9FH
# aoq2e26MHvVY9gCDA/JYsq7pGdogP8HRtrYfctSLANEBfHU16r3J05qX3kId+ZOc
# zgj5kjatVB+NdADVZKON/gnZruMvNYY2o1f4MXRJDMdTSlOLh0HCn2cQLwQCqjFb
# qrXuvTPSegOOzr4EWj7PtspIHBldNE2K9i697cvaiIo2p61Ed2p8xMJb82Yosn0z
# 4y25xUbI7GIN/TpVfHIqQ6Ku/qjTY6hc3hsXMrS+U0yy+GWqAXam4ToWd2UQ1KYT
# 70kZjE4YtL8Pbzg0c1ugMZyZZd/BdHLiRu7hAWE6bTEm4XYRkA6Tl4KSFLFk43es
# aUeqGkH/wyW4N7OigizwJWeukcyIPbAvjSabnf7+Pu0VrFgoiovRDiyx3zEdmcif
# /sYQsfch28bZeUz2rtY/9TCA6TD8dC3JE3rYkrhLULy7Dc90G6e8BlqmyIjlgp2+
# VqsS9/wQD7yFylIz0scmbKvFoW2jNrbM1pD2T7m3XDCCBu0wggTVoAMCAQICEAhP
# 3DNPfkVO28MPj/mSGDUwDQYJKoZIhvcNAQELBQAwaTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMTAeFw0yNjA4
# MDUwMDAwMDBaFw0zNzExMDQyMzU5NTlaMGMxCzAJBgNVBAYTAlVTMRcwFQYDVQQK
# Ew5EaWdpQ2VydCwgSW5jLjE7MDkGA1UEAxMyRGlnaUNlcnQgU0hBMjU2IFJTQTQw
# OTYgVGltZXN0YW1wIFJlc3BvbmRlciAyMDI2IDEwggIiMA0GCSqGSIb3DQEBAQUA
# A4ICDwAwggIKAoICAQC2e6byyf7NSvjUm0xls/04xjD4fAkOkbnGQi7+Wpx81iYx
# fzViaxSIctuH3KSl5YEYpMuFgGsA31N2D9ATMbfZdw5uaAhuWevQKhDdZIB4Nnqc
# fpfpWQXJiQnDdAElETC+bhSEvNLGbA8DtwUpFMQ4yyYQSPqomT92osQAv6hBi47A
# TZS6JfVWe6XxhF4jJZ3iSAuf2Cros1czRSmWRHqMv9AfGZvp8ygYElhudpQjtcPp
# woOl6QrZJUyV3iINvN4cO05prGV0fkjG426xDr2d3z9lcSIHkdvGPdGUrXdxfVbg
# OUVcp2/8ISEzwKPW++Wa+E2ujI91EZtukGWDJ/xZ27k3oHKEXBRGfRTqjOU+jE3b
# a/5++JSE/7oNHnjs5mekExYN96LV/mxUbCKJb8pBNY4r3uD7hEmk/M81XhVgwDA7
# aMzYC3LZBg9WY5BMmbSay5ecmtJuXaB/0nKWmQmVZeqTVDgsmzHP5MQuhAJkiWNu
# C9MmCg9TZHXbJ2/yLVSov9p16UDTLtT0+aa1vN71fHeu1qMLlLNB3WOB/ADCxr3S
# /1hxI92Z6jKgEED/btwIvbfuXkNNhg8MtDg43c4tMZae9FvqMOt/9PvmAxF9TNIs
# IFB8G6yb36ZJZGUL8N/pL971DyLXcK6HM5PYnH5X+eVtczhCgHCVQCF6XDAlPQID
# AQABo4IBlTCCAZEwDAYDVR0TAQH/BAIwADAdBgNVHQ4EFgQUFMljijAu1Er7bpTz
# 5uNAfvXszeIwHwYDVR0jBBgwFoAU729TSunkBnx6yuKQVvYv1Ensy04wDgYDVR0P
# AQH/BAQDAgeAMBYGA1UdJQEB/wQMMAoGCCsGAQUFBwMIMIGVBggrBgEFBQcBAQSB
# iDCBhTAkBggrBgEFBQcwAYYYaHR0cDovL29jc3AuZGlnaWNlcnQuY29tMF0GCCsG
# AQUFBzAChlFodHRwOi8vY2FjZXJ0cy5kaWdpY2VydC5jb20vRGlnaUNlcnRUcnVz
# dGVkRzRUaW1lU3RhbXBpbmdSU0E0MDk2U0hBMjU2MjAyNUNBMS5jcnQwXwYDVR0f
# BFgwVjBUoFKgUIZOaHR0cDovL2NybDMuZGlnaWNlcnQuY29tL0RpZ2lDZXJ0VHJ1
# c3RlZEc0VGltZVN0YW1waW5nUlNBNDA5NlNIQTI1NjIwMjVDQTEuY3JsMCAGA1Ud
# IAQZMBcwCAYGZ4EMAQQCMAsGCWCGSAGG/WwHATANBgkqhkiG9w0BAQsFAAOCAgEA
# jcU6YR6dUgrfmawJgH59KECxa9Ji8sEi2g10CBDaMiqsaxWyW5cwlT/6ZF5sFzna
# zqVsoC85U9dqLOYqQwst+UQQoNlDHgKRLa3xoc+OReFreFhnTXSG0Vrd2E2CZqUf
# m+5a+He1MJ/h+tNLuA+0Zzhn/Fo+FDYAHWZHx4R79ZsfRFYe9UiXpXBDf6DkUo18
# 3Y38NYmR/XfDYf7YZ+oR9t3flbDwK+hgGMs0gNNp1w9Z2CyOyI5or/sSwomAuNQ0
# hWC9xoU4stD8aWsD7RkcmgVRs6vlIk3zPKQ+ylcheWkMlj+CoVRlFE55pv0ZWCaF
# t04lwP/rdGHE9qEVQZtyRE42ox7oNgC/r+Y4bSlZ3dw9K2x1xLtu6PkPKeLBFjzK
# igwfqm3Hm+k/+lnME8F5kPZTgiy2HLEHklpryqs6QHnPXrRNeIzkAMyylnRN8P0w
# mirS0WkU+ywpEWFZ4QNg+9xS43tTuW9x0eXh7NDc1P/sV+zWxHXKH8tFt1ncHdVz
# qrZaYPyYMLSn2TOXajveJW1L3joiQSPsWRGxkbDDW15jERFE4LvjnGu2O9zD1nLJ
# SMdlYZEikl4w2w+q4IN/R+TIe0H4ngCI1moJCTbevGH4punIxM1Uoi0nmX3ZK+Xb
# RT01uowE5ViXWHng0RgsmrX/EdYUo80r3TfMlkD0/YMxggYzMIIGLwIBATBoMFQx
# CzAJBgNVBAYTAkdCMRgwFgYDVQQKEw9TZWN0aWdvIExpbWl0ZWQxKzApBgNVBAMT
# IlNlY3RpZ28gUHVibGljIENvZGUgU2lnbmluZyBDQSBSMzYCEAec4OTRFH+FzTlz
# z3YtN+swCQYFKw4DAhoFAKB4MBgGCisGAQQBgjcCAQwxCjAIoAKAAKECgAAwGQYJ
# KoZIhvcNAQkDMQwGCisGAQQBgjcCAQQwHAYKKwYBBAGCNwIBCzEOMAwGCisGAQQB
# gjcCARUwIwYJKoZIhvcNAQkEMRYEFHyCrx02lu1QZLMSkwB/sMTGLjrxMA0GCSqG
# SIb3DQEBAQUABIICANURg0oKjTiYqYSLk8MsC2616Wlbms8VLVey35YNM18FJGIm
# Kdpcfg3r+LERksFaa5Vvl1eBDlwfyGawfmy+EegK4e+4NVFUy1JoSY5NSsF2QLD2
# TI5Kt/CHBNyiafb+UD2AuqdPdvIo/MCy0AZCLkN4I7uNxC6rkD86LSIiAUlIOQ2+
# seEGFycADMxgA0BuAa5JCdVQGCjIc+9aLZscsUw2kLg6juZasLD0pKEXTr8KoX+J
# fNoUrzlGH2NM+nIJRlgGUeRI9kPDEjLrKsxI+KoTpNtKdLy9WuS9cgCnewt6U24l
# eIE6BVyRPcsIzdkLM8b2WEHQ+rV5axft/xlYFVEcA1Ux+uSutcvJVVWGdkPclBBt
# qXSfTyMLzpn+Rqus7Jjs6OvCUjGUr9Fyp04Qy3Gy2gk7F0a688TJiVH7/nxtQ9B+
# A55nBQOFx0aNHTvXH98YuCVrcZ0oNLI/z/1UbV85Si5DlNgz7hd8ClqyhoXEqlTs
# M+b3PryoeAdkq8Xn0sbKsQkdGiDRaA3m7ewjqkN1JO8GrPkXMUSnPWhh7lB18NrO
# j9skAY2mn75KygalPR5EM/E0YkQPgLPUuUSMMKPcX5OwLQAAB5pe3PzxQaaA1Vba
# 5sEUfCebylCY42QSGoSzJifWmZuSdfUMAdkns17viI7qxsQnjPlC6QTcNT3NoYID
# JjCCAyIGCSqGSIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+
# RU7bww+P+ZIYNTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG
# 9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTEyMzIxNDAzMFowLwYJKoZIhvcNAQkE
# MSIEIB6FStrWDN9rE9VdDePjRrioNrSG38Ymqz6sI7VaA5UBMA0GCSqGSIb3DQEB
# AQUABIICALMu0PlcZhIZwo5twLSii5SAGBJy+UEKudOlb8yYyFF/WC6JxHSH384P
# 3NtuhAAF9itij7mz/+JP5+Jcssq3nyT1c/vd8O6QDictWu3V9LXrWoUxPPwScitD
# IBPr7GlQ0CYjpmy80F+ODl16nYyoVxtiusMY7wb8wiOQESgFS5m82+OY7ZwDdh7j
# Tp18aIKMbUO0ct6JtfkfPY4rQ+xo4Q4LKhEDwvaTHzfoms7iUYyRhDSUAKx+LmiT
# elM9Q8dZKDJNSUFfEXENJ3BUnhuiaKihuRx00+C3OGGw7tNXOMdOlkjijygnu5rq
# U8D+kYMkQXV3/U0X8++Pdo4BHWWS27QiEZtF2eEfDtkfvBhwK4QXS/XyJrrrkuGT
# PFh52DEz9FTt5QRtytPhyQceCJ7n3DmVeBbS+J6foRjxv+UQLqK1q8tgqcVLb4Z0
# ZV8ekVySDOcqfCcc9pTsy5pqhnoZy3ZpaD7ZVadWbLI+DNFgZ0Qeh1HocU+Mr33O
# UZh9hpNsjpDaRBUKiibx1CbnusFAqKVYwUwtohULxemvKBDZPuQt70vITh93pRJ/
# 0PSrlETpT9StWXHCKebunbTeix0JKocf/hFvWdyOPMZFf4s7hGuDmRz1H6qf9WU5
# aNjZmYkaKHw44aU8ifaHzp3bbTlVvsuQV3WxjvB2FLFWaeV6N6K1
# SIG # End signature block
