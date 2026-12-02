<#
.SYNOPSIS
    Network Neighbors Discovery - BGP, EIGRP, CDP, and LLDP adjacency discovery for WhatsUp Gold.

.DESCRIPTION
    Walks the BGP4-MIB, CISCO-EIGRP-MIB, CISCO-CDP-MIB, and LLDP-MIB tables on each
    target router/switch over SNMP (optional SSH enrichment), then lets you choose
    what to do with the results:

      [1] Push to WhatsUp Gold (SNMP credential, neighbor-table and BGP peer monitors)
      [2] Export inventory and monitor plan to JSON
      [3] Export inventory and monitor plan to CSV
      [4] Show neighbor table in console
      [5] Generate network neighbor dashboard
      [6] Exit
      [7] Dashboard + Push to WUG

    Monitors created per device:
      - "Neighbors - <Protocol> Neighbor Table" SNMP Table active monitor (shared
        library entry; each WUG device discovers its own rows)
      - BGP: one SNMP active monitor per peer (state = established) plus state and
        established-time performance monitors
      - EIGRP: hold time, SRTT, RTO, retransmission, and retry performance monitors

    Protocols the device does not run produce no monitors, so no always-down
    table monitors are created.

.PARAMETER Target
    Router/switch address(es). Prompts when omitted in interactive mode.

.PARAMETER Protocols
    Protocols to walk. Default: BGP, EIGRP, CDP, LLDP.

.PARAMETER SnmpCredentialName
    Named SNMP vault entry shared with Cisco WLC and CUCM. Default: Cisco.Snmp.

.PARAMETER SnmpVersion
    Version to use when creating a missing entry; if specified for an existing
    entry, it must match. Existing entries otherwise select their stored version.

.PARAMETER UseSsh
    Also collect SSH show-command output for the dashboard (not used for monitors).

.PARAMETER SshCredentialName
    Vault entry holding the SSH account. Default: Cisco.Ssh.

.PARAMETER SnmpPort
    SNMP port. Default: 161.

.PARAMETER Action
    PushToWUG, ExportJSON, ExportCSV, ShowTable, Dashboard, DashboardAndPush, or None.

.PARAMETER WUGServer
    WhatsUp Gold server address. Omit to reuse the current session or the vault.

.PARAMETER WUGCredential
    PSCredential for WhatsUp Gold admin login.

.PARAMETER OutputPath
    Directory for dashboards and exports.

.PARAMETER PlanOutputPath
    Optional secret-redacted CLIXML monitor plan for the discovery runner.

.PARAMETER RequireCompletePush
    Fail a WUG push if any requested SNMP protocol walk failed.

.PARAMETER NonInteractive
    Suppress prompts; targets and vault credentials must already exist.

.EXAMPLE
    .\Setup-NetworkNeighbors-Discovery.ps1 -Target 10.0.0.1,10.0.0.2 -Action Dashboard

.EXAMPLE
    .\Setup-NetworkNeighbors-Discovery.ps1 -Target 10.0.0.1 -Protocols BGP -Action PushToWUG -NonInteractive
#>
[CmdletBinding()]
param(
    [string[]]$Target,

    [ValidateSet('BGP', 'EIGRP', 'CDP', 'LLDP')]
    [string[]]$Protocols = @('BGP', 'EIGRP', 'CDP', 'LLDP'),

    [Alias('SnmpProfile')]
    [ValidatePattern('^[\w\-\.]+$')]
    [string]$SnmpCredentialName = 'Cisco.Snmp',

    [ValidateSet(1, 2, 3)]
    [int]$SnmpVersion = 2,

    [switch]$CollectCredentialsOnly,

    [switch]$UseSsh,

    [string]$SshCredentialName = 'Cisco.Ssh',

    [ValidateRange(1, 65535)]
    [int]$SnmpPort = 161,

    [ValidateSet('PushToWUG', 'ExportJSON', 'ExportCSV', 'ShowTable', 'Dashboard', 'DashboardAndPush', 'None')]
    [string]$Action,

    [string]$WUGServer,

    [PSCredential]$WUGCredential,

    [string]$OutputPath,

    [string]$PlanOutputPath,

    [switch]$RequireCompletePush,

    [switch]$NonInteractive
)

if (-not $OutputPath) {
    if ($NonInteractive) { $OutputPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output' }
    else { $OutputPath = $env:TEMP }
}
if (-not (Test-Path $OutputPath)) { New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null }

$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
. (Join-Path $scriptDir 'DiscoveryHelpers.ps1')
. (Join-Path $scriptDir 'DiscoveryProvider-NetworkNeighbors.ps1')
$neighborDashboardPath = Join-Path (Split-Path $scriptDir -Parent) 'neighbors\Export-NetworkNeighborDashboard.ps1'
if (Test-Path $neighborDashboardPath) { . $neighborDashboardPath }

Write-Host '=== Network Neighbors Discovery (BGP / EIGRP / CDP / LLDP) ===' -ForegroundColor Cyan

try {
    $storedSnmp = Get-DiscoveryCredential -Name $SnmpCredentialName -ErrorAction Stop
}
catch {
    if ($_.Exception.Message -ne "Credential '$SnmpCredentialName' not found in vault.") { throw }
    $storedSnmp = $null
}
if (-not $storedSnmp) {
    if ($NonInteractive) { throw "SNMP vault entry '$SnmpCredentialName' is missing." }
    $collectArgs = @{
        VaultName = $SnmpCredentialName; SnmpVersion = $SnmpVersion
        Community = ''; Action = 'None'; CollectCredentialsOnly = $true; ErrorAction = 'Stop'
    }
    & (Join-Path $scriptDir 'Setup-CiscoWLC-Discovery.ps1') @collectArgs
    $storedSnmp = Get-DiscoveryCredential -Name $SnmpCredentialName -ErrorAction Stop
}
$snmp = ConvertFrom-DiscoverySnmpCredential -Stored $storedSnmp
if ($PSBoundParameters.ContainsKey('SnmpVersion') -and $snmp.SnmpVersion -ne $SnmpVersion) {
    throw "SNMP vault entry '$SnmpCredentialName' is version $($snmp.SnmpVersion), not $SnmpVersion. The entry was not changed."
}
if ($CollectCredentialsOnly) { return }

if ($Target) {
    $targets = @($Target | ForEach-Object { $_ -split '\s*,\s*' } | Where-Object { $_ })
}
elseif ($NonInteractive) {
    throw 'Target is required in non-interactive mode.'
}
else {
    $targetInput = Read-Host -Prompt 'Router/switch address(es), comma-separated'
    $targets = @($targetInput -split '\s*,\s*' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}
if ($targets.Count -eq 0) { throw 'At least one target is required.' }
Write-Host "  Targets:   $($targets -join ', ')"
Write-Host "  Protocols: $($Protocols -join ', ')"
Write-Host "  Output:    $OutputPath"

$snmpVersionName = "V$($snmp.SnmpVersion)"
Write-Host "Authentication: SNMP $snmpVersionName profile '$SnmpCredentialName' resolved." -ForegroundColor Green

$sshCredential = $null
if ($UseSsh) {
    $sshSplat = @{ Name = $SshCredentialName; CredType = 'PSCredential'; ProviderLabel = 'Network Neighbors SSH' }
    if ($NonInteractive) { $sshSplat.NonInteractive = $true }
    elseif ($Action) { $sshSplat.AutoUse = $true }
    $sshCredential = Resolve-DiscoveryCredential @sshSplat
    if (-not $sshCredential) { Write-Warning "No SSH credential in '$SshCredentialName'; continuing with SNMP only." }
}

$options = @{
    Community     = [string]$snmp.Community
    SnmpVersion   = $snmpVersionName
    SnmpSettings  = $snmp
    SnmpPort      = $SnmpPort
    Protocols     = $Protocols
}
if ($sshCredential) { $options['SshCredential'] = $sshCredential }

$plan = @(Invoke-Discovery -ProviderName 'NetworkNeighbors' -Target $targets -ApiPort $SnmpPort -Options $options)
if ($plan.Count -eq 0) { throw 'Network neighbor discovery returned no results. Check SNMP reachability and community.' }
if ($NonInteractive) {
    foreach ($targetAddress in $targets) {
        $carrier = $plan | Where-Object { $_.DeviceIP -eq $targetAddress -and $_.PSObject.Properties['NeighborCounts'] } | Select-Object -First 1
        if (-not $carrier) { throw "Network neighbor discovery returned no protocol results for '$targetAddress'." }
        foreach ($protocol in $Protocols) {
            if (-not $carrier.NeighborCounts.Contains($protocol) -or $carrier.NeighborCounts[$protocol] -eq 'error') {
                throw "$protocol discovery failed for '$targetAddress'."
            }
        }
    }
}
if ($PlanOutputPath) { Export-DiscoveryRunnerPlan -Plan $plan -Path $PlanOutputPath }

$rows = @($plan | Where-Object { $_.PSObject.Properties['NeighborRows'] } | ForEach-Object { @($_.NeighborRows) })
$monitorItems = @($plan | Where-Object { $_.ItemType -in @('ActiveMonitor', 'PerformanceMonitor') })
Write-Host ''
Write-Host 'Discovery complete.' -ForegroundColor Green
Write-Host "  Neighbor rows:        $($rows.Count)"
foreach ($group in @($rows | Group-Object -Property Protocol | Sort-Object Name)) {
    Write-Host ('    {0,-6} {1,5}' -f $group.Name, $group.Count) -ForegroundColor Gray
}
Write-Host "  Active monitors:      $(@($monitorItems | Where-Object ItemType -eq 'ActiveMonitor').Count)"
Write-Host "  Performance monitors: $(@($monitorItems | Where-Object ItemType -eq 'PerformanceMonitor').Count)"
$bgpDown = @($rows | Where-Object { $_.Protocol -eq 'BGP' -and $_.Source -eq 'SNMP' -and $_.State -ne 'Established' })
if ($bgpDown.Count) { Write-Warning "$($bgpDown.Count) BGP peer(s) not established: $(($bgpDown | ForEach-Object { "$($_.Target)->$($_.PeerAddress)" }) -join ', ')" }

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
    Write-Host '  [1] Push to WhatsUp Gold (SNMP credential + neighbor monitors)'
    Write-Host '  [2] Export inventory and monitor plan to JSON'
    Write-Host '  [3] Export inventory and monitor plan to CSV'
    Write-Host '  [4] Show neighbor table'
    Write-Host '  [5] Generate network neighbor dashboard'
    Write-Host '  [6] Exit'
    Write-Host '  [7] Dashboard + Push to WUG'
    Write-Host ''
    $choice = Read-Host -Prompt 'Choice [1-7]'
}
$actionsToRun = if ($choice -eq '7') { @('5', '1') } else { @($choice) }

foreach ($currentChoice in $actionsToRun) {
    switch ($currentChoice) {
        '2' {
            $jsonPath = Join-Path $OutputPath 'NetworkNeighbors-Inventory.json'
            $export = [ordered]@{ GeneratedAt = (Get-Date).ToString('o'); Targets = $targets; Neighbors = $rows; MonitorPlan = @($monitorItems | Export-DiscoveryPlan -Format Object) }
            [System.IO.File]::WriteAllText($jsonPath, ($export | ConvertTo-Json -Depth 8), (New-Object System.Text.UTF8Encoding($true)))
            Write-Host "Exported to $jsonPath" -ForegroundColor Green
        }
        '3' {
            $rows | Export-Csv -Path (Join-Path $OutputPath 'NetworkNeighbors-Inventory.csv') -NoTypeInformation -Encoding UTF8
            if ($monitorItems.Count) { $monitorItems | Export-DiscoveryPlan -Format CSV -Path (Join-Path $OutputPath 'NetworkNeighbors-Monitor-Plan.csv') }
            Write-Host "Exported neighbor inventory and monitor plan to $OutputPath" -ForegroundColor Green
        }
        '4' {
            $rows | Select-Object Target, Protocol, Source, PeerAddress, NeighborAddress, RemoteDeviceId, RemoteSystemName, LocalInterface, RemotePort, State, Status | Format-Table -AutoSize
        }
        '5' {
            if (-not (Get-Command -Name 'Export-NetworkNeighborDashboard' -ErrorAction SilentlyContinue)) {
                Write-Warning 'Export-NetworkNeighborDashboard.ps1 not found; skipping dashboard.'
            }
            elseif ($rows.Count -eq 0) {
                Write-Warning 'No neighbor rows were collected; skipping dashboard.'
            }
            else {
                $dashboard = Export-NetworkNeighborDashboard -Rows $rows -OutputDirectory $OutputPath
                Write-Host "Dashboard: $($dashboard.HtmlPath) ($($dashboard.RowCount) rows, $($dashboard.CorrelatedCount) correlated)" -ForegroundColor Green
            }
        }
        '6' { Write-Host 'No action taken.' -ForegroundColor Gray }
        '1' {
            Write-Host ''
            Write-Host 'WUG push: loading module and connecting ...' -ForegroundColor Cyan
            foreach ($targetAddress in $targets) {
                $targetItems = @($plan | Where-Object { $_.DeviceIP -eq $targetAddress })
                if (-not $targetItems.Count) {
                    throw "Network neighbor discovery produced no plan for '$targetAddress'; no WUG push was started."
                }
                if ($RequireCompletePush) {
                    $carrier = $targetItems | Where-Object { $_.PSObject.Properties['NeighborCounts'] } | Select-Object -First 1
                    if (-not $carrier) { throw "Network neighbor discovery returned no protocol results for '$targetAddress'; no WUG push was started." }
                    foreach ($protocol in $Protocols) {
                        if (-not $carrier.NeighborCounts.Contains($protocol) -or $carrier.NeighborCounts[$protocol] -eq 'error') {
                            throw "$protocol discovery failed for '$targetAddress'; no WUG push was started."
                        }
                    }
                }
            }
            $repoRoot = Split-Path (Split-Path $scriptDir -Parent) -Parent
            Import-Module (Join-Path $repoRoot 'WhatsUpGoldPS.psd1') -Force -ErrorAction Stop
            if (-not (Connect-WUGDiscoveryServer -WUGServer $WUGServer -WUGCredential $WUGCredential)) { throw 'Could not connect to WhatsUp Gold.' }

            $credentialType = "snmp$snmpVersionName"
            if ($snmpVersionName -eq 'V3') {
                $authCode = switch ($snmp.AuthProtocol) { 'MD5' { '1' } { $_ -in @('SHA', 'SHA1') } { '3' } default { throw "WUG credential creation does not support SNMPv3 auth protocol '$($snmp.AuthProtocol)'." } }
                $privacyCode = switch ($snmp.PrivacyProtocol) { 'DES' { '1' } { $_ -in @('AES', 'AES128') } { '3' } default { throw "WUG credential creation does not support SNMPv3 privacy protocol '$($snmp.PrivacyProtocol)'." } }
            }
            $credentialName = "WhatsUpGoldPS Neighbors SNMP $snmpVersionName ($SnmpCredentialName)"
            $credentialMatches = @(Get-WUGCredential -SearchValue $credentialName -Type $credentialType -View basic -ErrorAction Stop |
                Where-Object { $_.name -eq $credentialName })
            if ($credentialMatches.Count -gt 1) { throw "More than one WUG credential is named '$credentialName'." }
            $wugCredential = $credentialMatches | Select-Object -First 1
            if (-not $wugCredential) {
                Write-Host "  Creating WUG credential '$credentialName' ..." -ForegroundColor Yellow
                if ($snmpVersionName -eq 'V3') {
                    $wugCredential = Add-WUGCredential -Name $credentialName -Type $credentialType -SnmpV3Username $snmp.Username `
                        -SnmpV3Context $snmp.Context -SnmpV3AuthProtocol $authCode -SnmpV3AuthPassword $snmp.AuthPassword `
                        -SnmpV3EncryptProtocol $privacyCode -SnmpV3EncryptPassword $snmp.PrivacyPassword -Confirm:$false -ErrorAction Stop
                } else {
                    $wugCredential = Add-WUGCredential -Name $credentialName -Type $credentialType -SnmpReadCommunity $snmp.Community -Confirm:$false -ErrorAction Stop
                }
            }
            $wugCredentialId = if ($wugCredential.PSObject.Properties['resourceId']) { [string]$wugCredential.resourceId } else { [string]$wugCredential.id }
            if (-not $wugCredentialId) { throw "Could not resolve WUG credential '$credentialName'." }
            Write-Host "  SNMP credential: $credentialName (ID $wugCredentialId)" -ForegroundColor Gray

            $wugDeviceIds = New-Object 'System.Collections.Generic.List[int]'
            $pushPlan = New-Object 'System.Collections.Generic.List[object]'
            foreach ($targetAddress in $targets) {
                $match = Find-WUGDiscoveryDeviceMatch -Name $targetAddress -Address $targetAddress
                if ($match.LookupFailed) { throw "WUG lookup failed for '$targetAddress': $($match.Error)" }
                $wugDeviceId = $null
                if ($match.Found) {
                    $wugDeviceId = [int]$match.Device.id
                    Write-Host "  [EXISTS] $targetAddress (WUG ID $wugDeviceId)" -ForegroundColor Gray
                }
                elseif ($targetAddress -match '^\d{1,3}(\.\d{1,3}){3}$') {
                    Write-Host "  [CREATE] $targetAddress" -ForegroundColor Yellow
                    $createSplat = @{
                        displayName   = $targetAddress
                        DeviceAddress = $targetAddress
                        Brand         = 'Cisco'
                        PrimaryRole   = 'Router'
                        Note          = 'Added by WhatsUpGoldPS network neighbor discovery.'
                    }
                    $createSplat["CredentialSnmp$snmpVersionName"] = $credentialName
                    $created = Add-WUGDeviceTemplate @createSplat -ErrorAction Stop
                    if ($created.idMap) { $wugDeviceId = [int]($created.idMap | Select-Object -First 1).resultId }
                    if (-not $wugDeviceId) { throw "WUG did not return a device ID for '$targetAddress'." }
                }
                else {
                    throw "'$targetAddress' is not in WUG and is not an IPv4 address; add it to WUG first."
                }

                $assigned = @(Get-WUGDeviceCredential -DeviceId $wugDeviceId -Type snmp -ErrorAction Stop)
                if (-not @($assigned | Where-Object { $_.id -eq $wugCredentialId }).Count) {
                    $confirmation = Set-WUGDeviceCredential -DeviceId $wugDeviceId -CredentialId $wugCredentialId -Assign -Confirm:$false -ErrorAction Stop
                    if (-not $confirmation -or -not $confirmation.success) { throw "WUG did not confirm SNMP credential assignment on device $wugDeviceId." }
                }
                if (-not $wugDeviceIds.Contains($wugDeviceId)) { [void]$wugDeviceIds.Add($wugDeviceId) }

                foreach ($item in @($plan | Where-Object { $_.DeviceIP -eq $targetAddress })) {
                    $item.DeviceId = $wugDeviceId
                    [void]$pushPlan.Add($item)
                }
            }

            if ($pushPlan.Count -eq 0) { throw 'No network neighbor items to push.' }
            Write-Host "WUG push: syncing $($pushPlan.Count) plan item(s) ..." -ForegroundColor Cyan
            $sync = Invoke-WUGDiscoverySync -Plan $pushPlan.ToArray() -PerfPollingIntervalMinutes 5
            if (-not $sync -or $sync.Failed) { throw "Network neighbor sync failed: $($sync.Failed) item(s)." }
            $group = Sync-WUGDiscoveryDeviceGroup -Name 'NetworkNeighbors-WhatsUpGoldPS' -DeviceId $wugDeviceIds.ToArray() `
                -Description 'Routers and switches managed by WhatsUpGoldPS network neighbor discovery.' -Confirm:$false
            if (-not $group -or $group.Error -or -not $group.GroupId) { throw "Could not synchronize the network neighbor device group: $($group.Error)" }
            $groupIds = @(Get-WUGDeviceGroup -ConfigGroupId $group.GroupId -GroupDevices -GroupDevicesView id -ErrorAction Stop | ForEach-Object { [int]$_.id })
            $missingGroupIds = @($wugDeviceIds | Where-Object { $groupIds -notcontains $_ })
            if ($missingGroupIds.Count) { throw "Network neighbor device group is missing device IDs: $($missingGroupIds -join ', ')." }
            Write-Host ''
            Write-Host 'Push complete.' -ForegroundColor Green
            Write-Host "  Devices:              $($wugDeviceIds.Count)"
            Write-Host "  Active created:       $($sync.ActiveCreated)"
            Write-Host "  Performance created:  $($sync.PerfCreated)"
            Write-Host "  Assigned:             $($sync.Assigned)"
            Write-Host "  Skipped (existing):   $($sync.Skipped)"
            Write-Host "  Attributes set:       $($sync.AttrsUpdated)"
            if ($sync.Failed) { Write-Host "  Failed:               $($sync.Failed)" -ForegroundColor Red }
            if ($group.GroupId) { Write-Host "  Group: NetworkNeighbors-WhatsUpGoldPS (ID $($group.GroupId)); added $($group.Added)." -ForegroundColor Gray }
        }
        default { Write-Warning "Unrecognised choice '$currentChoice'." }
    }
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCtsQxWX1fa+vke
# naUTmPPZ7BViKVHuGlDFXin5GdAYiqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAM
# CilyLBwPcs17dzbqIG7APE3hvSRTlctiHqCG7G44sDANBgkqhkiG9w0BAQEFAASC
# AgBVf33/J2kCu9Hrhk3ovodll5SdPkPLNgf+DFQjKBheASB7reh4xSgXEQvpEXGQ
# 19GFCza3mn2h00jfarpllha9SbajBbPOcyaPyL66i7lYsgLWJfxcCn4NYDrE7lS6
# P1fCfskV7VsUqFFuU6/2SBUnLHPlFSayAZvca84PyIqj0NLVwbyvpgR9lItAxQ30
# H/iC/OTxmv1nbyxApx2OZV/PFyGNfbNvi9aSUulcMyYBzEpUbxc3xgXA/HTObfVJ
# nltdkdbYH4mMp34Wg2/KRfpnp5xE0SUpEfnN1cGRmX5fn+/J5vWhr6kugLbysi8g
# GvN7orxdM65lGWJGvihDPwS3WwjYLvhPhJipbYZan46Q/CC64xWrEe8VwtH01Lsv
# FNNTpppYDxceqcdRJYEX+Ig2mLWtmeEx5bqsM0OFpe5SZSXFLwREXJLVTS/O8++g
# /84Q7y9sebu6UGM4p3bUjyhMa9dzrSAYXwB7UnzVPimubBI6NERxKVEEjm/u/gcC
# cO2hwc5Si1SGRwfACD5yzZQcLcEuPkZLznEzR1QtIwP/MMWkqXF4M4eJyxgs6jP6
# buoob04O+QJBzuLhF9+CDMBmSo9BELJvb76XC+R4Hqn4ThsbI6HjZ2KwP8k7+Vzt
# 5uQt7//Hj9vojZ5Nt2XMUGReQI1e/w63rVVNrQVt91DDSqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDExNTE1NTFaMC8GCSqGSIb3DQEJBDEiBCDl4wXkwl73
# ravfqaGzUotXZpHb+BD1Jb/lT6j5SySyMTANBgkqhkiG9w0BAQEFAASCAgBUwR+L
# xl9Kp+jw4SKk7BfH9JC4iHWEZkTKg4+lXqD++12QTcqMAd6hJUm5APHMGcyh12sQ
# ICY4NBM4ZPuSH4eIXGMHRaCUueJ2nmk0RN642vy2A2rHoHkYlqJ/RhVFMGZKsgR9
# mq+CZkarlVeuk+z6yWo2THwOzU6/MgSyHK47e60EW3AO1kcaedqHOgLQPOWVnN4Q
# quuwUyotIVa3xJTHJlY5M59D1SM9jpsek6MDWAZlfSfALef5Ob/W6ejOJwtzckMY
# jSszNXTUcWVxdBLi6PkwoK70cE7AI5cgwGsvV5N2doBIeHJndrV7Bm45eoJ+vBo0
# v6N6TypYSMaCEpN5NhXGak6oBly5GRdkxUd9E95vx7uxkgLWg1oHitMhNnZBVKC8
# U7QV1YhnoeJi+0Ib+2uJK7ls/d/Mqat9NFZgaZ6bd9tV4x/r6nKeAJHypR/Bu/Kq
# FtBSmMt5hjKChSmhmWY8r6jwIpXBvCm1FdShlbiUmRYgufvVW08Y1cFiAqxVbqfg
# DJiQ7gfQ//pkQ0UqI4y7DPwKJDFxQMbwNDBaj/Oo6QpbtI0YydQYFaF/AEg13428
# lna8dfJWF3KnMox9kHBjaLjmIvV8p/L+l/2SIZMCIbGmt5urpFKj//zFHBt8dy3P
# kBn4A3PdKDJSPBdE5KiK4zTNQjIz0RKta2xxSg==
# SIG # End signature block
