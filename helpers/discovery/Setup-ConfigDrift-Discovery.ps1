<#
.SYNOPSIS
    Config Drift Discovery - Baseline, diff, and policy-check device configurations; publish ConfigDrift.* attributes to WUG.

.DESCRIPTION
    Pulls each device's configuration over SSH, compares it with the local baseline
    store, evaluates policy packs, and lets you choose what to do with the results:

      [1] Push to WhatsUp Gold (ConfigDrift.* device attributes)
      [2] Export audit results to JSON (includes line-level diffs)
      [3] Export checks to CSV
      [4] Show drift summary and diffs
      [5] Generate configuration drift dashboard
      [6] Exit
      [7] Dashboard + Push to WUG

    The first run for a device stores its baseline (ConfigDrift.Status = Baselined).
    Later runs report Clean or Drift. Create a WUG dynamic group on
    ConfigDrift.Status = Drift to alert on configuration changes.

.PARAMETER Target
    Device host names or IPv4 addresses. Prompts when omitted in interactive mode.

.PARAMETER FromWUGGroup
    Audit every device in this WhatsUp Gold device group instead of -Target.

.PARAMETER Profile
    Vendor profile: cisco-ios, cisco-nxos, cisco-asa, linux, generic. Default: cisco-ios.

.PARAMETER Command
    Collection command(s). Required for linux and generic profiles.

.PARAMETER PolicyPack
    Policy packs to evaluate: cisco-hardening, cisco-snmp, linux-ssh.

.PARAMETER SshCredentialName
    Vault entry holding the SSH PSCredential. Default: ConfigDrift.Ssh.

.PARAMETER StorePath
    Baseline store directory. Default: helpers\config-drift\config-baselines (shared with Get-ConfigDriftDashboard.ps1).

.PARAMETER UseGolden
    Compare against the approved (golden) baseline instead of the latest revision.

.PARAMETER UpdateBaseline
    Store the current configuration as a new revision after auditing.

.PARAMETER ApproveBaseline
    Store and approve the current configuration as the golden revision.

.PARAMETER Action
    PushToWUG, ExportJSON, ExportCSV, ShowTable, Dashboard, DashboardAndPush, or None.

.PARAMETER WUGServer
    WhatsUp Gold server address. Omit to reuse the current session or the vault.

.PARAMETER WUGCredential
    PSCredential for WhatsUp Gold admin login.

.PARAMETER OutputPath
    Directory for dashboards and exports.

.PARAMETER PlanOutputPath
    Optional secret-redacted CLIXML inventory plan for the discovery runner.

.PARAMETER NonInteractive
    Suppress prompts; targets and the vault credential must already exist.

.EXAMPLE
    .\Setup-ConfigDrift-Discovery.ps1 -Target 10.0.0.1,10.0.0.2 -Profile cisco-ios -PolicyPack cisco-hardening -Action Dashboard

.EXAMPLE
    .\Setup-ConfigDrift-Discovery.ps1 -FromWUGGroup 'Core Routers' -Action DashboardAndPush -NonInteractive
#>
[CmdletBinding()]
param(
    [string[]]$Target,

    [string]$FromWUGGroup,

    [ValidateSet('cisco-ios', 'cisco-nxos', 'cisco-asa', 'linux', 'generic')]
    [string]$Profile = 'cisco-ios',

    [string[]]$Command,

    [ValidateSet('cisco-hardening', 'cisco-snmp', 'linux-ssh')]
    [string[]]$PolicyPack,

    [string]$SshCredentialName = 'ConfigDrift.Ssh',

    [ValidateRange(1, 65535)]
    [int]$SshPort = 22,

    [ValidateRange(5, 600)]
    [int]$TimeoutSeconds = 60,

    [string[]]$IgnorePattern = @(),

    [string]$StorePath,

    [switch]$UseGolden,

    [switch]$UpdateBaseline,

    [switch]$ApproveBaseline,

    [ValidateSet('PushToWUG', 'ExportJSON', 'ExportCSV', 'ShowTable', 'Dashboard', 'DashboardAndPush', 'None')]
    [string]$Action,

    [string]$WUGServer,

    [PSCredential]$WUGCredential,

    [string]$OutputPath,

    [string]$PlanOutputPath,

    [switch]$NonInteractive
)

if (-not $OutputPath) {
    if ($NonInteractive) { $OutputPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output' }
    else { $OutputPath = $env:TEMP }
}
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }

$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
$repoRoot = Split-Path (Split-Path $scriptDir -Parent) -Parent
if (-not $StorePath) { $StorePath = Join-Path (Split-Path $scriptDir -Parent) 'config-drift\config-baselines' }
. (Join-Path $scriptDir 'DiscoveryHelpers.ps1')
. (Join-Path $scriptDir 'DiscoveryProvider-ConfigDrift.ps1')
$dynDashPath = Join-Path (Split-Path $scriptDir -Parent) 'reports\Export-DynamicDashboardHtml.ps1'
if (Test-Path $dynDashPath) { . $dynDashPath }

Write-Host '=== Configuration Drift Discovery ===' -ForegroundColor Cyan
if ($Profile -in @('linux', 'generic') -and -not $Command) { throw "Profile '$Profile' has no default command; pass -Command." }

$wugConnected = $false
if ($FromWUGGroup) {
    Import-Module (Join-Path $repoRoot 'WhatsUpGoldPS.psd1') -Force -ErrorAction Stop
    if (-not (Connect-WUGDiscoveryServer -WUGServer $WUGServer -WUGCredential $WUGCredential)) { throw 'Could not connect to WhatsUp Gold.' }
    $wugConnected = $true
    $targets = @(Get-ConfigDriftTarget -GroupName $FromWUGGroup | ForEach-Object { $_.Target })
    Write-Host "  Resolved $($targets.Count) device(s) from WUG group '$FromWUGGroup'."
}
elseif ($Target) {
    $targets = @($Target | ForEach-Object { $_ -split '\s*,\s*' } | Where-Object { $_ })
}
elseif ($NonInteractive) {
    throw 'Target or -FromWUGGroup is required in non-interactive mode.'
}
else {
    $targetInput = Read-Host -Prompt 'Device host name(s) or IP address(es), comma-separated'
    $targets = @($targetInput -split '\s*,\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
if ($targets.Count -eq 0) { throw 'At least one target is required.' }
Write-Host "  Targets: $($targets.Count)  Profile: $Profile  Policy: $(if ($PolicyPack) { $PolicyPack -join ', ' } else { 'none' })"
Write-Host "  Baselines: $StorePath"

$credSplat = @{ Name = $SshCredentialName; CredType = 'PSCredential'; ProviderLabel = 'Config Drift SSH' }
if ($NonInteractive) { $credSplat.NonInteractive = $true }
elseif ($Action) { $credSplat.AutoUse = $true }
Write-Host "Authentication: resolving SSH credential from vault entry '$SshCredentialName' ..." -ForegroundColor Cyan
$sshCredential = Resolve-DiscoveryCredential @credSplat
if (-not $sshCredential) { throw "No SSH credential available in '$SshCredentialName'." }
Write-Host "Authentication: using SSH account '$($sshCredential.UserName)'." -ForegroundColor Green

$options = @{
    Credential      = $sshCredential
    SshPort         = $SshPort
    TimeoutSeconds  = $TimeoutSeconds
    Profile         = $Profile
    StorePath       = $StorePath
    IgnorePattern   = $IgnorePattern
    UseGolden       = [bool]$UseGolden
    UpdateBaseline  = [bool]$UpdateBaseline
    ApproveBaseline = [bool]$ApproveBaseline
}
if ($Command) { $options['Command'] = $Command }
if ($PolicyPack) { $options['PolicyPack'] = $PolicyPack }

$plan = @(Invoke-Discovery -ProviderName 'ConfigDrift' -Target $targets -ApiPort $SshPort -Options $options)
if ($PlanOutputPath) { Export-DiscoveryRunnerPlan -Plan $plan -Path $PlanOutputPath }
$audits = @($plan | Where-Object { $_.PSObject.Properties['ConfigDriftAudit'] })
$checks = @($audits | ForEach-Object { @($_.ConfigDriftChecks) })
$audited = @($audits | ForEach-Object { $_.DeviceIP })
foreach ($missing in @($targets | Where-Object { $audited -notcontains $_ })) {
    $checks += [pscustomobject]@{ Target = $missing; Category = 'Collection'; Check = 'Configuration retrieval'; Status = 'Fail'; Value = 'error'; Detail = 'SSH collection failed; see warnings above.' }
}

Write-Host ''
Write-Host "Audit complete: $($audits.Count) of $($targets.Count) device(s) collected." -ForegroundColor Green
foreach ($group in @($audits | Group-Object { $_.Attributes['ConfigDrift.Status'] } | Sort-Object Name)) {
    Write-Host ('  {0,-10} {1,5}' -f $group.Name, $group.Count) -ForegroundColor $(if ($group.Name -eq 'Drift') { 'Yellow' } else { 'Gray' })
}

$choice = $null
if ($Action) {
    $choice = switch ($Action) {
        'PushToWUG' { '1' } 'ExportJSON' { '2' } 'ExportCSV' { '3' } 'ShowTable' { '4' }
        'Dashboard' { '5' } 'None' { '6' } 'DashboardAndPush' { '7' }
    }
}
if (-not $choice -and $NonInteractive) { $choice = '5' }
if (-not $choice) {
    Write-Host ''
    Write-Host 'What would you like to do?' -ForegroundColor Cyan
    Write-Host '  [1] Push ConfigDrift.* attributes to WhatsUp Gold'
    Write-Host '  [2] Export audit results (with diffs) to JSON'
    Write-Host '  [3] Export checks to CSV'
    Write-Host '  [4] Show drift summary and diffs'
    Write-Host '  [5] Generate configuration drift dashboard'
    Write-Host '  [6] Exit'
    Write-Host '  [7] Dashboard + Push to WUG'
    Write-Host ''
    $choice = Read-Host -Prompt 'Choice [1-7]'
}
$actionsToRun = if ($choice -eq '7') { @('5', '1') } else { @($choice) }

foreach ($currentChoice in $actionsToRun) {
    switch ($currentChoice) {
        '2' {
            $jsonPath = Join-Path $OutputPath 'ConfigDrift-Audit.json'
            $export = @($audits | ForEach-Object {
                $a = $_.ConfigDriftAudit
                [pscustomobject]@{ Target = $a.Target; Status = $_.Attributes['ConfigDrift.Status']; Hash = $a.Hash; BaselineHash = $a.BaselineHash; AddedLines = $a.AddedLines; RemovedLines = $a.RemovedLines; LineCount = $a.LineCount; Checks = $a.Checks; Diff = $a.Diff }
            })
            [System.IO.File]::WriteAllText($jsonPath, ($export | ConvertTo-Json -Depth 6), (New-Object System.Text.UTF8Encoding($true)))
            Write-Host "Exported to $jsonPath" -ForegroundColor Green
        }
        '3' {
            $checks | Export-Csv -Path (Join-Path $OutputPath 'ConfigDrift-Checks.csv') -NoTypeInformation -Encoding UTF8
            Write-Host "Exported checks to $OutputPath" -ForegroundColor Green
        }
        '4' {
            $checks | Select-Object Target, Category, Check, Status, Value | Format-Table -AutoSize
            foreach ($item in @($audits | Where-Object { $_.ConfigDriftAudit.DriftDetected })) {
                Write-Host "=== $($item.DeviceIP) ===" -ForegroundColor Cyan
                Write-Host (Format-ConfigDiff -Diff @($item.ConfigDriftAudit.Diff | Where-Object { $_.Operation -eq 'Added' -or $_.Operation -eq 'Removed' }))
            }
        }
        '5' {
            if (-not (Get-Command -Name 'Export-DynamicDashboardHtml' -ErrorAction SilentlyContinue)) { Write-Warning 'Dashboard generator not available.'; continue }
            if ($checks.Count -eq 0) { Write-Warning 'No checks to render.'; continue }
            $htmlPath = Join-Path $OutputPath 'Config-Drift-Dashboard.html'
            $checks | Export-DynamicDashboardHtml -OutputPath $htmlPath -ReportTitle 'Configuration Drift Audit' `
                -CardField @('Status', 'Category', 'Target') -StatusField 'Status' -ExportPrefix 'config_drift' | Out-Null
            Write-Host "Dashboard: $htmlPath" -ForegroundColor Green
        }
        '6' { Write-Host 'No action taken.' -ForegroundColor Gray }
        '1' {
            Write-Host ''
            Write-Host 'WUG push: publishing ConfigDrift.* attributes ...' -ForegroundColor Cyan
            $missingTargets = @($targets | Where-Object { $audited -notcontains $_ })
            if ($missingTargets.Count) { throw "Configuration audit failed for $($missingTargets -join ', '); no WUG push was started." }
            if (-not $wugConnected) {
                Import-Module (Join-Path $repoRoot 'WhatsUpGoldPS.psd1') -Force -ErrorAction Stop
                if (-not (Connect-WUGDiscoveryServer -WUGServer $WUGServer -WUGCredential $WUGCredential)) { throw 'Could not connect to WhatsUp Gold.' }
                $wugConnected = $true
            }
            $wugDeviceIds = New-Object 'System.Collections.Generic.List[int]'
            $pushPlan = New-Object 'System.Collections.Generic.List[object]'
            foreach ($item in $audits) {
                $wugDeviceId = Resolve-WUGDiscoveryTargetDevice -Target $item.DeviceIP -Note 'Added by WhatsUpGoldPS config drift discovery.'
                if (-not $wugDeviceId) { throw "Could not resolve a WUG device for '$($item.DeviceIP)'." }
                $item.DeviceId = $wugDeviceId
                [void]$pushPlan.Add($item)
                if (-not $wugDeviceIds.Contains($wugDeviceId)) { [void]$wugDeviceIds.Add($wugDeviceId) }
            }
            if ($pushPlan.Count -eq 0) { throw 'No configuration audits to push.' }
            $sync = Invoke-WUGDiscoverySync -Plan $pushPlan.ToArray()
            if (-not $sync -or $sync.Failed) { throw "Configuration drift sync failed: $($sync.Failed) item(s)." }
            $group = Sync-WUGDiscoveryDeviceGroup -Name 'ConfigDrift-WhatsUpGoldPS' -DeviceId $wugDeviceIds.ToArray() `
                -Description 'Devices audited by WhatsUpGoldPS configuration drift discovery.' -Confirm:$false
            if (-not $group -or $group.Error -or -not $group.GroupId) { throw "Could not synchronize the configuration drift device group: $($group.Error)" }
            $groupIds = @(Get-WUGDeviceGroup -ConfigGroupId $group.GroupId -GroupDevices -GroupDevicesView id -ErrorAction Stop | ForEach-Object { [int]$_.id })
            $missingGroupIds = @($wugDeviceIds | Where-Object { $groupIds -notcontains $_ })
            if ($missingGroupIds.Count) { throw "Configuration drift device group is missing device IDs: $($missingGroupIds -join ', ')." }
            Write-Host ''
            Write-Host 'Push complete.' -ForegroundColor Green
            Write-Host "  Devices:        $($wugDeviceIds.Count)"
            Write-Host "  Attributes set: $($sync.AttrsUpdated)"
            if ($sync.Failed) { Write-Host "  Failed:         $($sync.Failed)" -ForegroundColor Red }
            if ($group.GroupId) { Write-Host "  Group: ConfigDrift-WhatsUpGoldPS (ID $($group.GroupId)); added $($group.Added)." -ForegroundColor Gray }
            Write-Host '  Tip: create a dynamic group on ConfigDrift.Status = Drift to alert on changes.' -ForegroundColor DarkGray
        }
        default { Write-Warning "Unrecognised choice '$currentChoice'." }
    }
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCC6qQpoiTBZepTI
# NAEcsUMQdoDJIr9u6A95JNm16/APjaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBY
# yiDRiENLxmJ4GvYxpy/Mmfvx6hLzORcQGRT+TVrOrzANBgkqhkiG9w0BAQEFAASC
# AgBbIoKm+yHu8ve3BW1bw6be7y5NaS+FfHrcSS3iFIlBfFQkgaE3hwtXn6NmZNRX
# q5j3eusNSkdZ2h8ZSunYidH0Ft9e0srZV/OMMclSOHR8bYqCQi5duwrbB9CcbEoT
# Fij8CCg+YU2VFAngWcs0AaK55kqUTt1dIokQ1QYNZWgtUDp9QRy9Iisrmb176w3S
# Kimv8t2J+4uAqiDO54H48JUnx3P8TNIgBTS4xko4TFKbNU1zgAcW8AdZoPA5VTEC
# b3brI5n6vs9MnnzTlvtl8kJQnbroVf8DkbJLo+ezikDfGB6NeRLiiB2SVp80B6n/
# vURPAZG9LKHAsmYgm8F5HzCxSr/oufHvRwQ7YN0zc6TBs+gaKG/r5X1iEZ3kScfe
# 2BHkqQQaYixyn3DwOe7km0lAqpDntqIh49rE40aw0M9MMjrQt7p5TTADNtovHco/
# PH28Fjq9UllMlA/sIwMn2angczQoLz6sAPh5cra4MoPQD2GIoq5JoPkHpROP40ud
# 2WFy/WSmr5expPEqbto9x2/pw1NgEr3ZRiNHvq/12Nm30SiZ1zLLZdHVftibergl
# x2yRj+LGNFNU2iZb+m9ThwZ6z6of1bUQw2n/+cV2kkZ/rG8sCt19os+fzW1OC3gh
# 8ZYsSGTBFBhoyaK2kRpWIECpqScJZx15nKjWOmo8PHoCzqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjExMjIxNzU2MTBaMC8GCSqGSIb3DQEJBDEiBCBi4ba5j28e
# aBYYOoyC0LpPyVCPFEHq+5x9irDlx5ExozANBgkqhkiG9w0BAQEFAASCAgCvJeD0
# vXZgoVnq90VPpVF3k1stn5/kNMgfVm+bg+6znWNc87YQxw15j7KigtDmNDKkUdEp
# QNKOWo2knQH6TP8z3LcvT7bJtlcO4gImOrIctb4M2RigHL+HQslCSsCyeufDtdx7
# 3nUlO91zdrvr67Rwh983PnEKS6uTX3Wp2Zh1nKUfuqFxI6a8jaUmG5b13MjTZzWv
# utVDKeIxkZoJZLwHRk8X3JXdnaG5gR1loQ1Dxlh2hkwQUh1bogUH01TC+HjGAuNd
# 4WsJYwqasaIvSlPJfQxf6FP8BVlYF7UbYaiTpMz+AoJkAmPI/IMrCN7BvUCWfdJR
# H1Yb+O4WGy6Q82wFacPGs3YQDYOLGwUhbQtrhVh0aa2uIJ/bX409P/hQzG1s6QGD
# 812d21gCtgpDfnFGGvKY+kNgv6pRqFXQL5mu9uvVdlCoT7Uu+9qoqxPWpOkKAaLX
# v6zxd5v1J6cewKV+m/cfWft/zLUFsI9j5fFk7NjamqdstgwTQvsLRCm+RXCyqGmx
# yFxCvvszJYJCmpHvr+Ob9YUX3wqNYAWjcaEMwoMWW7zHDmKGVMTDz3ZT4YhCoMy4
# sHu2sVCSz4eQccWZwpB7GbpSEIg7Didhh6+f6OOv7ivfDXfuRuoMdj2IKZyzc3et
# Fl/PvWRZXkbUf6GmTHGVqehAuCgYTiuRmr/nJA==
# SIG # End signature block
