<#
.SYNOPSIS
    Discovers BGP, EIGRP, CDP, and LLDP neighbors over SNMP and plans WUG monitors.

.DESCRIPTION
    Wraps the protocol helpers in helpers\bgp, helpers\eigrp, helpers\cdp, and
    helpers\lldp. Each target is walked once per enabled protocol; the results are
    returned as discovery items plus inventory rows for the neighbor dashboard.

    Monitor plan:
      - One shared SNMP Table active monitor per protocol (adjacency/neighbor rows).
      - BGP: per-peer SNMP active monitor (state = established) plus state and
        established-time performance monitors.
      - EIGRP: per-neighbor hold time, SRTT, RTO, retransmission, and retry
        performance monitors.

    Context options (ctx.Options):
      Community, SnmpVersion (V1|V2|V3), SnmpSettings, SnmpPort, SnmpTimeoutMs,
      Protocols (subset of BGP, EIGRP, CDP, LLDP),
      SshCredential (PSCredential, optional), SshPort, SshTimeoutSeconds
#>

$script:NeighborProviderRoot = Split-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) -Parent

foreach ($neighborHelper in @(
        'bgp\Get-BgpPeerInventory.ps1', 'bgp\New-BgpMonitorPlan.ps1',
        'eigrp\Get-EigrpNeighborInventory.ps1', 'eigrp\New-EigrpMonitorPlan.ps1',
        'cdp\Get-CdpNeighborInventory.ps1', 'cdp\New-CdpMonitorPlan.ps1',
        'lldp\Get-LldpNeighborInventory.ps1', 'lldp\New-LldpMonitorPlan.ps1')) {
    $neighborHelperPath = Join-Path $script:NeighborProviderRoot $neighborHelper
    if (-not (Test-Path -LiteralPath $neighborHelperPath)) { throw "Network neighbor helper not found: $neighborHelperPath" }
    . $neighborHelperPath
}

if (-not (Get-Command -Name 'Register-DiscoveryProvider' -ErrorAction SilentlyContinue)) {
    $helpersPath = Join-Path $PSScriptRoot 'DiscoveryHelpers.ps1'
    if (-not (Test-Path $helpersPath)) { throw 'DiscoveryHelpers.ps1 is required.' }
    . $helpersPath
}

function ConvertTo-NeighborDiscoveredItem {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][object]$PlanEntry,
        [Parameter(Mandatory = $true)][string]$Protocol,
        [Parameter(Mandatory = $true)][string]$TargetAddress,
        [Parameter(Mandatory = $true)][int]$DeviceId
    )

    $tags = @($PlanEntry.Tags)
    if ($PlanEntry.Type -eq 'SNMPTable') {
        # Shared name: the SNMP table monitor discovers rows per device, so one library entry serves all devices.
        $name = "Neighbors - $Protocol Neighbor Table"
        return (New-DiscoveredItem -Name $name -ItemType 'ActiveMonitor' -MonitorType 'SNMPTable' `
            -MonitorParams $PlanEntry.Parameters -UniqueKey "Neighbors:${Protocol}:table" `
            -DeviceId $DeviceId -Tags $tags)
    }

    $metric = (($PlanEntry.Name -replace '\s*\[[^\]]*\]', '') -replace "^$Protocol\s+", '').Trim()
    $peerLabel = if ($PlanEntry.Name -match '\[([^\]]+)\]') { $Matches[1] } else { $PlanEntry.Instance }
    return (New-DiscoveredItem -Name "Neighbors - $Protocol $metric - $peerLabel - $TargetAddress" `
        -ItemType 'PerformanceMonitor' -MonitorType 'Snmp' `
        -MonitorParams @{ SnmpOID = [string]$PlanEntry.Oid; SnmpInstance = [string]$PlanEntry.Instance } `
        -UniqueKey "Neighbors:${TargetAddress}:${Protocol}:$($PlanEntry.Instance):$metric" `
        -DeviceId $DeviceId -Tags $tags)
}

function Get-NetworkNeighborSnmpV3Table {
    [CmdletBinding()]
    param([string]$Target, [string]$BaseOid, [hashtable]$Settings, [int]$Port, [int]$Timeout)

    $modulePath = Join-Path $script:NeighborProviderRoot 'snmp\WhatsUpGoldPS.Snmp\WhatsUpGoldPS.Snmp.psd1'
    Import-Module $modulePath -ErrorAction Stop
    Import-SharpSnmpLib -ErrorAction Stop | Out-Null
    $address = $null
    if (-not [Net.IPAddress]::TryParse($Target, [ref]$address)) {
        $address = [Net.Dns]::GetHostAddresses($Target) | Where-Object { $_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork } | Select-Object -First 1
        if (-not $address) { throw "No IPv4 address found for SNMP target '$Target'." }
    }
    $walk = Invoke-SNMPBulkWalkFriendly -Target $address.ToString() -Table $BaseOid -Version V3 `
        -Port $Port -Timeout $Timeout -MaxRepetitions 25 -Username $Settings.Username `
        -ContextName $Settings.Context -AuthProtocol $Settings.AuthProtocol -AuthPassword $Settings.AuthPassword `
        -PrivProtocol $Settings.PrivacyProtocol -PrivPassword $Settings.PrivacyPassword -ErrorAction Stop
    foreach ($item in $walk.Variables) {
        $value = $item.Data.ToString()
        if ($item.Data.TypeCode.ToString() -eq 'OctetString' -and ($value -match '[^\x20-\x7E]' -or $value.Contains('?'))) {
            $value = $item.Data.ToHexString()
        }
        [pscustomobject]@{ OID = $item.Id.ToString(); Type = $item.Data.TypeCode.ToString(); Value = $value }
    }
}

Register-DiscoveryProvider -Name 'NetworkNeighbors' `
    -MatchAttribute 'DiscoveryHelper.NetworkNeighbors' `
    -AuthType 'BasicAuth' `
    -DefaultPort 161 `
    -DefaultProtocol 'snmp' `
    -IgnoreCertErrors $true `
    -DiscoverScript {
        param($ctx)

        $options = if ($ctx.Options) { $ctx.Options } else { @{} }
        $community = if ($options.Community) { [string]$options.Community } else { 'public' }
        $snmpVersion = if ($options.SnmpVersion) { [string]$options.SnmpVersion } else { 'V2' }
        if ($snmpVersion -notin @('V1', 'V2', 'V3')) { throw "Unsupported SNMP version '$snmpVersion'." }
        if ($snmpVersion -eq 'V3' -and -not $options.SnmpSettings) { throw 'SNMPv3 settings are required for network neighbor discovery.' }
        $snmpPort = if ($options.SnmpPort) { [int]$options.SnmpPort } else { 161 }
        $timeoutMs = if ($options.SnmpTimeoutMs) { [int]$options.SnmpTimeoutMs } else { 5000 }
        $protocols = if ($options.Protocols) { @($options.Protocols) } else { @('BGP', 'EIGRP', 'CDP', 'LLDP') }
        $target = [string]$ctx.DeviceIP
        $deviceId = [int]$ctx.DeviceId
        $snmpSplat = @{ Target = $target; Community = $community; SnmpVersion = $snmpVersion; Port = $snmpPort; Timeout = $timeoutMs }

        $items = New-Object 'System.Collections.Generic.List[object]'
        $rows = New-Object 'System.Collections.Generic.List[object]'
        $counts = [ordered]@{}

        foreach ($protocol in $protocols) {
            Write-Host "Neighbors: walking $protocol on $target ..." -ForegroundColor Cyan
            $inventory = @()
            $plan = @()
            try {
                switch ($protocol) {
                    'BGP' {
                        if ($snmpVersion -eq 'V3') {
                            $map = Get-BgpOidMap
                            $table = @(Get-NetworkNeighborSnmpV3Table -Target $target -BaseOid $map.PeerTable -Settings $options.SnmpSettings -Port $snmpPort -Timeout $timeoutMs)
                            $inventory = @(ConvertFrom-BgpTable -Rows $table -OidMap $map)
                        } else { $inventory = @(Get-BgpPeerInventory @snmpSplat) }
                        $plan = @(New-BgpMonitorPlan -DeviceId $deviceId -DeviceName $target -Peers $inventory)
                    }
                    'EIGRP' {
                        if ($snmpVersion -eq 'V3') {
                            $map = Get-EigrpOidMap
                            $table = @(Get-NetworkNeighborSnmpV3Table -Target $target -BaseOid $map.PeerTable -Settings $options.SnmpSettings -Port $snmpPort -Timeout $timeoutMs)
                            $inventory = @(ConvertFrom-EigrpTable -Rows $table -OidMap $map)
                        } else { $inventory = @(Get-EigrpNeighborInventory @snmpSplat) }
                        $plan = @(New-EigrpMonitorPlan -DeviceId $deviceId -DeviceName $target -Neighbors $inventory)
                    }
                    'CDP' {
                        if ($snmpVersion -eq 'V3') {
                            $map = Get-CdpOidMap
                            $table = @(Get-NetworkNeighborSnmpV3Table -Target $target -BaseOid $map.CacheTable -Settings $options.SnmpSettings -Port $snmpPort -Timeout $timeoutMs)
                            $inventory = @(ConvertFrom-CdpTable -Rows $table -OidMap $map)
                        } else { $inventory = @(Get-CdpNeighborInventory @snmpSplat) }
                        $plan = @(New-CdpMonitorPlan -DeviceId $deviceId -DeviceName $target)
                    }
                    'LLDP' {
                        if ($snmpVersion -eq 'V3') {
                            $map = Get-LldpOidMap
                            $table = @(Get-NetworkNeighborSnmpV3Table -Target $target -BaseOid $map.RemoteTable -Settings $options.SnmpSettings -Port $snmpPort -Timeout $timeoutMs)
                            $inventory = @(ConvertFrom-LldpTable -Rows $table -OidMap $map)
                        } else { $inventory = @(Get-LldpNeighborInventory @snmpSplat) }
                        $plan = @(New-LldpMonitorPlan -DeviceId $deviceId -DeviceName $target)
                    }
                    default { Write-Warning "Unknown neighbor protocol '$protocol'; skipping."; continue }
                }
            }
            catch {
                Write-Warning "Neighbors: $protocol walk failed on ${target}: $($_.Exception.Message)"
                $counts[$protocol] = 'error'
                continue
            }

            $counts[$protocol] = $inventory.Count
            Write-Host "  $protocol rows: $($inventory.Count)" -ForegroundColor Gray
            foreach ($row in $inventory) {
                $row | Add-Member -NotePropertyName Protocol -NotePropertyValue $protocol -Force
                $row | Add-Member -NotePropertyName Target -NotePropertyValue $target -Force
                [void]$rows.Add($row)
            }

            # Skip monitors for protocols the device does not run; an empty table monitor would always be down.
            if ($inventory.Count -eq 0) { continue }

            foreach ($entry in $plan) {
                [void]$items.Add((ConvertTo-NeighborDiscoveredItem -PlanEntry $entry -Protocol $protocol -TargetAddress $target -DeviceId $deviceId))
            }

            if ($protocol -eq 'BGP') {
                $oidMap = Get-BgpOidMap
                foreach ($peer in $inventory) {
                    [void]$items.Add((New-DiscoveredItem -Name "Neighbors - BGP Peer Established - $($peer.PeerAddress) - $target" `
                        -ItemType 'ActiveMonitor' -MonitorType 'SNMP' `
                        -MonitorParams @{ SnmpOID = "$($oidMap.PeerTable).$($oidMap.State)"; SnmpInstance = [string]$peer.Index; SnmpCheckType = 'constant'; SnmpValue = 6 } `
                        -UniqueKey "Neighbors:${target}:BGP:$($peer.Index):established" `
                        -DeviceId $deviceId -Tags @('bgp', 'snmp', 'peer', 'availability')))
                }
            }
        }

        $sshCredential = $options.SshCredential
        if ($sshCredential) {
            $sshSplat = @{ Target = $target; Username = $sshCredential.UserName; SecurePassword = $sshCredential.Password }
            if ($options.SshPort) { $sshSplat['Port'] = [int]$options.SshPort }
            if ($options.SshTimeoutSeconds) { $sshSplat['TimeoutSeconds'] = [int]$options.SshTimeoutSeconds }
            foreach ($protocol in $protocols) {
                $sshScript = switch ($protocol) {
                    'BGP' { 'bgp\Get-BgpSshInventory.ps1' }
                    'EIGRP' { 'eigrp\Get-EigrpSshInventory.ps1' }
                    'CDP' { 'cdp\Get-CdpSshInventory.ps1' }
                    'LLDP' { 'lldp\Get-LldpSshInventory.ps1' }
                }
                if (-not $sshScript) { continue }
                try {
                    . (Join-Path $script:NeighborProviderRoot $sshScript)
                    $sshRows = switch ($protocol) {
                        'BGP' { @(Get-BgpSshInventory @sshSplat) }
                        'EIGRP' { @(Get-EigrpSshInventory @sshSplat) }
                        'CDP' { @(Get-CdpSshInventory @sshSplat) }
                        'LLDP' { @(Get-LldpSshInventory @sshSplat) }
                    }
                    foreach ($row in $sshRows) {
                        $row | Add-Member -NotePropertyName Protocol -NotePropertyValue $protocol -Force
                        [void]$rows.Add($row)
                    }
                    Write-Host "  $protocol SSH rows: $(@($sshRows).Count)" -ForegroundColor Gray
                }
                catch {
                    Write-Warning "Neighbors: $protocol SSH collection failed on ${target}: $($_.Exception.Message)"
                }
            }
        }

        $summary = ($counts.Keys | ForEach-Object { "$_=$($counts[$_])" }) -join '; '
        $attributes = @{
            'Neighbors.LastScan'  = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
            'Neighbors.Protocols' = $summary
        }
        foreach ($protocol in $counts.Keys) {
            if ($counts[$protocol] -is [int]) { $attributes["Neighbors.$($protocol)Count"] = [string]$counts[$protocol] }
        }
        $bgpDown = @($rows | Where-Object { $_.Protocol -eq 'BGP' -and $_.Source -eq 'SNMP' -and $_.State -ne 'Established' }).Count
        if ($counts.Contains('BGP') -and $counts['BGP'] -is [int]) { $attributes['Neighbors.BGPNotEstablished'] = [string]$bgpDown }

        # Carry inventory on the first item so the setup script can build dashboards and attributes.
        if ($items.Count -eq 0) {
            $carrier = [PSCustomObject]@{ Name = "Neighbors - inventory - $target"; ItemType = 'Inventory'; MonitorType = ''; MonitorParams = @{}; UniqueKey = "Neighbors:${target}:inventory"; DeviceId = $deviceId; Attributes = $attributes; Tags = @('inventory') }
            [void]$items.Add($carrier)
        }
        else {
            $items[0].Attributes = $attributes
        }
        $items[0] | Add-Member -NotePropertyName 'NeighborRows' -NotePropertyValue $rows.ToArray() -Force
        $items[0] | Add-Member -NotePropertyName 'NeighborCounts' -NotePropertyValue $counts -Force

        Write-Host "Neighbors: $target -> $summary; $(@($items | Where-Object ItemType -ne 'Inventory').Count) monitor item(s)." -ForegroundColor Green
        return $items.ToArray()
    }

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBcxMx/4wQZ8aR1
# Dt4JtsSJRp4CJ/xrPwXQ6TfsO2DTIKCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAe
# UxdN7+GAgslRM0phe4UC2pK2GT1bClOdNCbmvlwH9zANBgkqhkiG9w0BAQEFAASC
# AgCW4J+/t3rO9ob2JjzbnlXQjur9K6IUG5EGwaAN7d9XOuT6ke4P5gHcL14DMAN7
# FNyAj92ax1Jj0NeBA7vZ8C3btqWdKYSRXPmGDkbwZdwI0MxNpQhsok68TZev+sBj
# 394Rf61jKsmlDl/gGp7/mfQ4btZqYdf8EtRyUzvqS9UNWB0te2L26+daskEIlZ99
# Hu7tIVQEDlXR+UGGPbepzv5Yc9FIsVo4v8r+D8rOPdAliETwtLKTBMpokLfVpS2b
# W5Pn7E2lSdf87ZjAM/fzt8uvlSdpXZhKTLuf1F9NtjrYb0R9va39RymuQsVfTWw8
# sHW9DiqXrXTJ+b0I2ptsPfh28eDvtIq2N7wrlUtzthSqY+1HwDkBS9qTQcxITrci
# 78bGGckiy9S7qGHOJiawfwa7KnsIyuJ9AfYgC95xYka8nHfsD3OFemm+79LBDhJ4
# BHeJ2PXzdPd7/iT+BlDaZjqUZDrPTxQDl23xkOVptCN9CNMsOZaF/RFB2XJ8Kd9Y
# 8JJ/8rHidmAdKF2mEIUkPgskPa5tU3UfzK7msSoEIGwVr2rRCw7xOzGdC42cDPcm
# /oMAK5HU/b9K9sCRWsgCzmwjnGqXkntF7XljrA7htOexA5ONVASrVqTAEk47HBW1
# 3A5oc5LjltmfH+l+r9QvradNcwgtTqIu8s4arOVttZFmn6GCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDExMjQ2MzhaMC8GCSqGSIb3DQEJBDEiBCBqBumfnD2l
# uQo28bvkUsQ3iFGB6Uv5bVv3975TLtJHITANBgkqhkiG9w0BAQEFAASCAgCDCyz8
# /9DXFz15wQWmRFXClMeFlwi194y2eDddro5ZJK90fjXbu7FZLdfF6ejwo8nMR/gL
# L0D/Ctbisyb2qs6IYwgjgKwzJY0KaieDidbY2d+meKfFR5jSrNosO6vIS+2QqmMQ
# GnGX9smUSdUcwDs63RJis5o64jiTdDpk40ecUSc9I6zhTvydzLOGTf6ejMVHU0C3
# W2I6PVvcMa+9tX4al/ePWLd5Nn1oZTZbAlXWDX/SVa8sQvKTV/YuWnak5F8AoptI
# qUb/LZzpFvUQtPD9QdjaUtSY2/fDT8yfJhZaJvoyDW2pAqxvVQ9KXpq+6xGAfi7b
# mqz1EY9u9NJKG8Q1dV8QXjH69EX8ctKPcX4edknFx7xCTrR79OJKDM3BlioSiZWv
# GECh1dHAY+qx9HYISkv6+XcQPFhEfUjjYm7VaJ4LCLUVXkZBuJXKZ2ScAgRZEbuw
# yKrL+xJQPSB8k+mjPrtDMtYZ2yVyf377cdfR2XWcFCmDRs0Iu2qphanIl6gsS4Ra
# cu9bQ7QJnSO3ZgoZRny8QKnISUkKcOzQSzAM6OoefjDPFKBpUVPUK8ffU0V3nKFg
# duec0AOFg0mm30A30bcUqxjmq4lEiRLuvqcQ1aFqavrJMRh4FF8F/KXFR1Q024F3
# 4+3LV3XCQp6IdZajRVV+9iB3BLPW3d9VG1k7ZQ==
# SIG # End signature block
