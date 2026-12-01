#requires -Version 5.1

<#
.SYNOPSIS
    Cisco Wireless LAN Controller (WLC) discovery provider for SNMP-based monitoring.

.DESCRIPTION
    Registers a CiscoWLC discovery provider that uses the WhatsUpGoldPS.Snmp module
    to walk Cisco LWAPP MIBs and derive comprehensive wireless network inventory:
      - Access Points (APs) with health, uptime, radio status
      - Wireless Clients with SSID, AP mapping, authentication status
      - WLANs with SSIDs, security profiles, and client counts
      - Rogue APs/Clients detected by the WLC
      - Controller system information and statistics

    All SNMP data is translated via comprehensive MIB dictionaries into user-friendly
    labels for dashboards and reports. Data is segregated by table and joined where
    appropriate (e.g., client-to-AP mapping, WLAN-to-SSID mapping).

    This provider integrates seamlessly with the discovery framework and can generate
    interactive Bootstrap Table dashboards via Export-DynamicDashboardHtml.

.NOTES
    Requires: DiscoveryHelpers.ps1 and WhatsUpGoldPS.Snmp module
    Encoding: UTF-8 with BOM
    SNMPv3 discovery is supported by Setup-CiscoWLC-Discovery.ps1, not the
    registered provider's direct Invoke-Discovery path.
#>

if (-not (Get-Command -Name 'Register-DiscoveryProvider' -ErrorAction SilentlyContinue)) {
    $discoveryPath = Join-Path (Split-Path $MyInvocation.MyCommand.Path -Parent) 'DiscoveryHelpers.ps1'
    if (Test-Path $discoveryPath) {
        . $discoveryPath
    }
    else {
        throw 'DiscoveryHelpers.ps1 not found. Load it before this provider.'
    }
}

# Load SNMP module
$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
$snmpModulePath = Join-Path (Split-Path $scriptDir -Parent) 'snmp\WhatsUpGoldPS.Snmp\WhatsUpGoldPS.Snmp.psd1'
if (-not (Test-Path $snmpModulePath)) {
    throw "WhatsUpGoldPS.Snmp module not found at: $snmpModulePath"
}
Import-Module $snmpModulePath -Force -ErrorAction Stop

# ============================================================================
#  region MIB Translation Dictionaries
# ============================================================================

<#
.SYNOPSIS
    Comprehensive MIB translation maps for all Cisco LWAPP/wireless OIDs.

.DESCRIPTION
    These dictionaries provide human-readable labels for all enumerated values
    in Cisco wireless controller MIBs. Used throughout the provider to ensure
    all dashboard/report data is user-friendly.
#>

function Get-CiscoWLCMibTranslations {
    [CmdletBinding()]
    param()

    return @{
        # CISCO-LWAPP-AP-MIB: cLApEntry (1.3.6.1.4.1.9.9.513.1.1.1.1)
        APColumns = @{
            2  = 'Name'                # cLApName
            3  = 'SoftwareVersion'     # cLApSoftwareVersion
            4  = 'BootVersion'         # cLApBootVersion
            5  = 'PrimaryMwarName'     # cLApPrimaryMwarName
            6  = 'Reset'               # cLApReset (1=true, 2=false)
            7  = 'StaticIPAddress'     # cLApStaticIPAddress
            8  = 'StaticIPNetMask'     # cLApStaticIPNetMask
            9  = 'StaticIPGateway'     # cLApStaticIPGateway
            10 = 'CurrentIPAddress'    # cLApIPAddress
            11 = 'NetMask'             # cLApIPNetMask
            12 = 'Gateway'             # cLApGateway
            13 = 'Uptime'              # cLApUpTime
            14 = 'LWAPPUpTime'         # cLApLwappUpTime
            15 = 'JoinTakenTime'       # cLApJoinTakenTime
            16 = 'Location'            # cLApLocation
            17 = 'MonitorOnlyMode'     # cLApMonitorOnlyMode (1=monitor, 2=local, 3=flexconnect, etc.)
            18 = 'Type'                # cLApType (numeric model identifier)
            19 = 'SecondaryMwarName'   # cLApSecondaryMwarName
            20 = 'TertiaryMwarName'    # cLApTertiaryMwarName
            21 = 'IsStaticIP'          # cLApIsStaticIPAddress (1=true, 2=false)
            22 = 'NetmaskType'         # cLApNetmaskType
            23 = 'GatewayType'         # cLApGatewayType
            24 = 'Model'               # cLApModel (string, e.g., "AIR-CAP3702I-A-K9")
            25 = 'SerialNumber'        # cLApSerialNumber
            26 = 'CertificateType'     # cLApCertificateType
            27 = 'EthernetMacAddress'  # cLApEthernetMacAddress
            28 = 'AdminStatus'         # cLApAdminStatus (1=enable, 2=disable)
            29 = 'ApMode'              # cLApApMode
            30 = 'FailoverPriority'    # cLApFailoverPriority
            31 = 'APGroupName'         # cLApAPGroupName
            32 = 'Retransmit'          # cLApRetransmit
            33 = 'EncryptionEnable'    # cLApEncryptionEnable
            34 = 'FailoverMwarName'    # cLApFailoverMwarName
            35 = 'DataEncryptionStatus'# cLApDataEncryptionStatus
            36 = 'PowerStatus'         # cLApPowerStatus (1=normal, 2=low, 3=medium, 4=high)
            37 = 'TelnetEnable'        # cLApTelnetEnable
            38 = 'SshEnable'           # cLApSshEnable
            39 = 'PreStdStateEnable'   # cLApPreStdStateEnable
            40 = 'PwrInjectorState'    # cLApPwrInjectorState
            41 = 'PwrInjectorSelection'# cLApPwrInjectorSelection
            42 = 'PwrInjectorSwMac'    # cLApPwrInjectorSwMac
        }

        # CISCO-LWAPP-DOT11-CLIENT-MIB: cldcClientEntry (1.3.6.1.4.1.9.9.599.1.3.1.1)
        ClientColumns = @{
            1  = 'MacAddress'          # cldcClientMacAddress (from index)
            2  = 'Status'              # cldcClientStatus (1=idle, 2=aaaPending, 3=authenticated, 4=associated, 5=powersave, 6=disassociated, 7=tobedeleted, 8=probing, 9=blacklisted)
            3  = 'WLAN'                # cldcClientWlanProfileName
            4  = 'WlanID'              # cldcClientWlanID
            5  = 'WgbStatus'           # cldcClientWgbStatus
            6  = 'WgbMacAddress'       # cldcClientWgbMacAddress
            7  = 'Protocol'            # cldcClientProtocol (1=dot11a, 2=dot11b, 3=dot11g, 4=unknown, 5=mobile, 6=dot11n-2.4, 7=dot11n-5, 8=dot11ac, 9=dot11ax-2.4, 10=dot11ax-5, 11=dot11ax-6)
            8  = 'AssocAPMacAddress'   # cldcAssociationMode
            9  = 'APMacAddress'        # cldcApMacAddress
            10 = 'IfSlotId'            # cldcIfSlotId
            11 = 'Username'            # cldcClientUserName
            12 = 'IPAddress'           # cldcClientIPAddress
            13 = 'NACState'            # cldcClientNACState
            14 = 'Quarantine'          # cldcClientQuarantineVLAN
            15 = 'AccessVLAN'          # cldcClientAccessVLAN
            16 = 'LoginTime'           # cldcClientLoginTime
            17 = 'Uptime'              # cldcClientUpTime
            18 = 'PowerSaveMode'       # cldcClientPowerSaveMode
            19 = 'DeviceType'          # cldcClientDeviceType
            20 = 'SecurityPolicy'      # cldcClientSecurityPolicy
            21 = 'EncryptionCipher'    # cldcClientEncryptionCipher
            22 = 'EapType'             # cldcClientEapType
            23 = 'CCXVersion'          # cldcClientCCXVersion
            24 = 'E2EVersion'          # cldcClientE2EVersion
            25 = 'Interface'           # cldcClientInterface
            26 = 'SSID'                # cldcClientSSID
            27 = 'AuthMode'            # cldcClientAuthenticationAlgorithm
            28 = 'PostureState'        # cldcClientPostureState
            29 = 'MobilityStatus'      # cldcClientMobilityStatus
            30 = 'AnchorAddress'       # cldcClientAnchorAddress
            31 = 'DataSwitching'       # cldcClientDataSwitching
        }

        # CISCO-LWAPP-WLAN-MIB: cLWlanConfigEntry (1.3.6.1.4.1.9.9.512.1.1.1.1)
        WLANColumns = @{
            1  = 'SSID'                # cLWlanSsid
            2  = 'ProfileName'         # cLWlanProfileName
            3  = 'RowStatus'           # cLWlanRowStatus
            4  = 'IsWired'             # cLWlanIsWired
            5  = 'AdminStatus'         # cLWlanAdminStatus (1=enable, 2=disable)
            6  = 'SecurityAuthType'    # cLWlanSecurityAuthType
            7  = 'BroadcastSsid'       # cLWlanBroadcastSsid
            8  = 'InfrastructureMode'  # cLWlanInfrastructureMode
            9  = 'MaxAssociations'     # cLWlanMaxAssociations
            10 = 'LoadBalance'         # cLWlanLoadBalancing
            11 = 'RadioPolicy'         # cLWlanRadioPolicy (1=all, 2=dot11b-only, 3=dot11a-only, 4=dot11g-only, 5=dot11ag)
            12 = 'MulticastInterface'  # cLWlanMulticastInterface
            13 = 'DhcpServer'          # cLWlanDhcpServer
            14 = 'StorageType'         # cLWlanStorageType
            15 = 'InterfaceName'       # cLWlanInterfaceName
            16 = 'ClientTimeout'       # cLWlanClientTimeout
        }

        # Client Status Enumeration (cldcClientStatus)
        ClientStatus = @{
            '1' = 'idle'
            '2' = 'aaaPending'
            '3' = 'authenticated'
            '4' = 'associated'
            '5' = 'powersave'
            '6' = 'disassociated'
            '7' = 'tobedeleted'
            '8' = 'probing'
            '9' = 'blacklisted'
        }

        # Client Protocol Enumeration (cldcClientProtocol)
        ClientProtocol = @{
            '1'  = 'dot11a'
            '2'  = 'dot11b'
            '3'  = 'dot11g'
            '4'  = 'unknown'
            '5'  = 'mobile'
            '6'  = 'dot11n-2.4GHz'
            '7'  = 'dot11n-5GHz'
            '8'  = 'dot11ac'
            '9'  = 'dot11ax-2.4GHz'
            '10' = 'dot11ax-5GHz'
            '11' = 'dot11ax-6GHz'
        }

        # AP Mode Enumeration (cLApMonitorOnlyMode / cLApApMode)
        APMode = @{
            '1'  = 'monitor'
            '2'  = 'local'
            '3'  = 'flexconnect'
            '4'  = 'bridge'
            '5'  = 'sniffer'
            '6'  = 'reap'
            '7'  = 'rogueDetector'
            '8'  = 'sensor'
        }

        # AP Power Status (cLApPowerStatus)
        APPowerStatus = @{
            '1' = 'normal'
            '2' = 'low'
            '3' = 'medium'
            '4' = 'high'
        }

        # AP Admin Status (cLApAdminStatus)
        APAdminStatus = @{
            '1' = 'enable'
            '2' = 'disable'
        }

        # WLAN Security Auth Type (cLWlanSecurityAuthType)
        WLANSecurityAuthType = @{
            '1'  = 'open'
            '2'  = 'wep'
            '3'  = 'wpa'
            '4'  = 'wpa2'
            '5'  = 'wpa3'
            '128' = 'unknown'
        }

        # WLAN Radio Policy (cLWlanRadioPolicy)
        WLANRadioPolicy = @{
            '1' = 'all'
            '2' = 'dot11b-only'
            '3' = 'dot11a-only'
            '4' = 'dot11g-only'
            '5' = 'dot11ag'
        }
    }
}

# ============================================================================
#  region Helper Functions
# ============================================================================

function ConvertFrom-SNMPMacAddress {
    <#
    .SYNOPSIS
        Converts SNMP OID index suffix to MAC address format.
    .DESCRIPTION
        Many Cisco LWAPP tables use MAC addresses as index suffixes.
        This function converts index components like "0.6.120.62.165.126"
        to "00:06:78:3E:A5:7E".
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$IndexSuffix
    )

    if ([string]::IsNullOrWhiteSpace($IndexSuffix)) { return '' }
    
    $parts = $IndexSuffix.Split('.') | Where-Object { $_ -ne '' } | ForEach-Object { [int]$_ }
    if ($parts.Count -eq 0) { return '' }
    
    return ($parts | ForEach-Object { '{0:X2}' -f $_ }) -join ':'
}

function ConvertFrom-SNMPOctetString {
    <#
    .SYNOPSIS
        Converts SNMP OctetString to readable format (MAC, IP, or string).
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Value,
        
        [Parameter()]
        [ValidateSet('mac', 'ipv4', 'string')]
        [string]$Format = 'string'
    )

    if ([string]::IsNullOrWhiteSpace($Value)) { return '' }

    switch ($Format) {
        'mac' {
            # If it looks like hex bytes, convert to MAC
            if ($Value -match '^([0-9A-Fa-f]{2}[:\-]?){5}[0-9A-Fa-f]{2}$') {
                return ($Value -replace '[:\-]', '') -replace '..', '$0:' -replace ':$'
            }
            # Otherwise treat as raw bytes
            $bytes = [System.Text.Encoding]::ASCII.GetBytes($Value)
            return ($bytes | ForEach-Object { '{0:X2}' -f $_ }) -join ':'
        }
        'ipv4' {
            if ($Value -match '^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$') {
                return $Value
            }
            $bytes = [System.Text.Encoding]::ASCII.GetBytes($Value)
            if ($bytes.Count -ge 4) {
                return ($bytes[0..3] -join '.')
            }
            return $Value
        }
        default {
            # Clean non-printable characters
            return [regex]::Replace($Value, '[\x00-\x1F\x7F]', '')
        }
    }
}

function Resolve-MibTranslation {
    <#
    .SYNOPSIS
        Translates a MIB enumeration value to human-readable label.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [hashtable]$Map,
        
        [Parameter()]
        [string]$Value
    )

    if ([string]::IsNullOrWhiteSpace($Value)) { return $Value }
    if ($Map.ContainsKey($Value)) { return $Map[$Value] }
    return $Value
}

function Invoke-CiscoWLCCommunityWalk {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][string]$Table,
        [string]$Version = 'V2',
        [string]$Community = 'public',
        [int]$Timeout = 5000,
        [int]$MaxRepetitions = 10
    )

    $walkParams = @{
        Target = $Target; Table = $Table; Version = $Version
        Community = $Community; Timeout = $Timeout; ErrorAction = 'Stop'
    }
    if ($Version -eq 'V1') {
        return Invoke-SNMPWalk @walkParams
    }
    $walkParams['MaxRepetitions'] = $MaxRepetitions
    return Invoke-SNMPBulkWalk @walkParams
}

function Get-CiscoWLCSystemInfo {
    <#
    .SYNOPSIS
        Queries basic system information from WLC.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Target,
        
        [Parameter(Mandatory)]
        [hashtable]$SNMPParams
    )

    $systemOIDs = @(
        '1.3.6.1.2.1.1.1.0',  # sysDescr
        '1.3.6.1.2.1.1.3.0',  # sysUpTime
        '1.3.6.1.2.1.1.5.0',  # sysName
        '1.3.6.1.2.1.1.6.0'   # sysLocation
    )

    try {
        $result = Get-SNMP -Target $Target -Variables $systemOIDs @SNMPParams -ErrorAction Stop
        
        return @{
            Description = if ($result[0]) { [string]$result[0].Data } else { '' }
            Uptime      = if ($result[1]) { [string]$result[1].Data } else { '' }
            Name        = if ($result[2]) { [string]$result[2].Data } else { '' }
            Location    = if ($result[3]) { [string]$result[3].Data } else { '' }
        }
    }
    catch {
        Write-Warning "Failed to query system info from ${Target}: $_"
        return @{
            Description = ''
            Uptime = ''
            Name = ''
            Location = ''
        }
    }
}

function Get-CiscoWLCAccessPoints {
    <#
    .SYNOPSIS
        Queries and translates all AP data from Cisco LWAPP-AP-MIB.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Target,
        
        [Parameter(Mandatory)]
        [hashtable]$SNMPParams,
        
        [Parameter(Mandatory)]
        [hashtable]$Translations
    )

    Write-Verbose "Querying AP table from $Target..."
    
    try {
        $apWalk = Invoke-CiscoWLCCommunityWalk -Target $Target -Table '1.3.6.1.4.1.9.9.513.1.1.1.1' @SNMPParams -MaxRepetitions 25 -ErrorAction Stop
        
        if (-not $apWalk.Variables -or $apWalk.Variables.Count -eq 0) {
            Write-Warning "No AP data returned from $Target"
            return @()
        }

        Write-Verbose "Retrieved $($apWalk.Variables.Count) AP variables"
        
        # Group by MAC address (index)
        $apByMac = @{}
        $apPrefix = '1.3.6.1.4.1.9.9.513.1.1.1.1'
        
        foreach ($var in $apWalk.Variables) {
            $oid = [string]$var.Id
            if (-not $oid.StartsWith("$apPrefix.")) { continue }
            
            $suffix = $oid.Substring($apPrefix.Length + 1)
            $parts = $suffix.Split('.')
            if ($parts.Count -lt 2) { continue }
            
            $col = [int]$parts[0]
            $macIndex = ($parts[1..($parts.Count - 1)] -join '.')
            $macAddr = ConvertFrom-SNMPMacAddress -IndexSuffix $macIndex
            
            if (-not $apByMac.ContainsKey($macAddr)) {
                $apByMac[$macAddr] = @{
                    MacAddress = $macAddr
                }
            }
            
            $colName = if ($Translations.APColumns.ContainsKey($col)) {
                $Translations.APColumns[$col]
            } else {
                "Col$col"
            }
            
            $value = [string]$var.Data
            
            # Apply translations for known fields
            if ($colName -eq 'ApMode' -and $Translations.APMode.ContainsKey($value)) {
                $value = $Translations.APMode[$value]
            }
            elseif ($colName -eq 'PowerStatus' -and $Translations.APPowerStatus.ContainsKey($value)) {
                $value = $Translations.APPowerStatus[$value]
            }
            elseif ($colName -eq 'AdminStatus' -and $Translations.APAdminStatus.ContainsKey($value)) {
                $value = $Translations.APAdminStatus[$value]
            }
            
            $apByMac[$macAddr][$colName] = $value
        }
        
        return $apByMac.Values
    }
    catch {
        $isEndOfMib = ($_.Exception.Message -like '*empty array*' -or $_.Exception.Message -like '*endOfMibView*' -or $_.Exception.Message -like '*NoSuchObject*')
        if ($isEndOfMib -and $apByMac.Count -gt 0) {
            Write-Verbose "[SNMP] End-of-MIB signal after collecting $($apByMac.Count) AP(s) -- treating as success."
            return $apByMac.Values
        }
        Write-Warning "Failed to query AP table from ${Target}: $_"
        return @()
    }
}

function Get-CiscoWLCClients {
    <#
    .SYNOPSIS
        Queries and translates all wireless client data from Cisco LWAPP-DOT11-CLIENT-MIB.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Target,
        
        [Parameter(Mandatory)]
        [hashtable]$SNMPParams,
        
        [Parameter(Mandatory)]
        [hashtable]$Translations
    )

    Write-Verbose "Querying client table from $Target..."
    
    try {
        $clientWalk = Invoke-CiscoWLCCommunityWalk -Target $Target -Table '1.3.6.1.4.1.9.9.599.1.3.1.1' @SNMPParams -MaxRepetitions 25 -ErrorAction Stop
        
        if (-not $clientWalk.Variables -or $clientWalk.Variables.Count -eq 0) {
            Write-Warning "No client data returned from $Target"
            return @()
        }

        Write-Verbose "Retrieved $($clientWalk.Variables.Count) client variables"
        
        # Group by client MAC address (index)
        $clientByMac = @{}
        $clientPrefix = '1.3.6.1.4.1.9.9.599.1.3.1.1'
        
        foreach ($var in $clientWalk.Variables) {
            $oid = [string]$var.Id
            if (-not $oid.StartsWith("$clientPrefix.")) { continue }
            
            $suffix = $oid.Substring($clientPrefix.Length + 1)
            $parts = $suffix.Split('.')
            if ($parts.Count -lt 2) { continue }
            
            $col = [int]$parts[0]
            $macIndex = ($parts[1..($parts.Count - 1)] -join '.')
            $macAddr = ConvertFrom-SNMPMacAddress -IndexSuffix $macIndex
            
            if (-not $clientByMac.ContainsKey($macAddr)) {
                $clientByMac[$macAddr] = @{
                    MacAddress = $macAddr
                }
            }
            
            $colName = if ($Translations.ClientColumns.ContainsKey($col)) {
                $Translations.ClientColumns[$col]
            } else {
                "Col$col"
            }
            
            $value = [string]$var.Data
            
            # Apply translations for known fields
            if ($colName -eq 'Status' -and $Translations.ClientStatus.ContainsKey($value)) {
                $value = $Translations.ClientStatus[$value]
            }
            elseif ($colName -eq 'Protocol' -and $Translations.ClientProtocol.ContainsKey($value)) {
                $value = $Translations.ClientProtocol[$value]
            }
            elseif ($colName -eq 'APMacAddress') {
                $value = ConvertFrom-SNMPOctetString -Value $value -Format 'mac'
            }
            elseif ($colName -eq 'IPAddress') {
                $value = ConvertFrom-SNMPOctetString -Value $value -Format 'ipv4'
            }
            
            $clientByMac[$macAddr][$colName] = $value
        }
        
        return $clientByMac.Values
    }
    catch {
        $isEndOfMib = ($_.Exception.Message -like '*empty array*' -or $_.Exception.Message -like '*endOfMibView*' -or $_.Exception.Message -like '*NoSuchObject*')
        if ($isEndOfMib -and $clientByMac.Count -gt 0) {
            Write-Verbose "[SNMP] End-of-MIB signal after collecting $($clientByMac.Count) client(s) -- treating as success."
            return $clientByMac.Values
        }
        Write-Warning "Failed to query client table from ${Target}: $_"
        return @()
    }
}

function Get-CiscoWLCWLANs {
    <#
    .SYNOPSIS
        Queries and translates WLAN configuration from Cisco LWAPP-WLAN-MIB.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Target,
        
        [Parameter(Mandatory)]
        [hashtable]$SNMPParams,
        
        [Parameter(Mandatory)]
        [hashtable]$Translations
    )

    Write-Verbose "Querying WLAN table from $Target..."
    
    try {
        $wlanWalk = Invoke-CiscoWLCCommunityWalk -Target $Target -Table '1.3.6.1.4.1.9.9.512.1.1.1.1' @SNMPParams -MaxRepetitions 25 -ErrorAction Stop
        
        if (-not $wlanWalk.Variables -or $wlanWalk.Variables.Count -eq 0) {
            Write-Warning "No WLAN data returned from $Target"
            return @()
        }

        Write-Verbose "Retrieved $($wlanWalk.Variables.Count) WLAN variables"
        
        # Group by WLAN ID (index)
        $wlanById = @{}
        $wlanPrefix = '1.3.6.1.4.1.9.9.512.1.1.1.1'
        
        foreach ($var in $wlanWalk.Variables) {
            $oid = [string]$var.Id
            if (-not $oid.StartsWith("$wlanPrefix.")) { continue }
            
            $suffix = $oid.Substring($wlanPrefix.Length + 1)
            $parts = $suffix.Split('.')
            if ($parts.Count -lt 2) { continue }
            
            $col = [int]$parts[0]
            $wlanId = $parts[1]
            
            if (-not $wlanById.ContainsKey($wlanId)) {
                $wlanById[$wlanId] = @{
                    WlanID = $wlanId
                }
            }
            
            $colName = if ($Translations.WLANColumns.ContainsKey($col)) {
                $Translations.WLANColumns[$col]
            } else {
                "Col$col"
            }
            
            $value = [string]$var.Data
            
            # Apply translations for known fields
            if ($colName -eq 'SecurityAuthType' -and $Translations.WLANSecurityAuthType.ContainsKey($value)) {
                $value = $Translations.WLANSecurityAuthType[$value]
            }
            elseif ($colName -eq 'RadioPolicy' -and $Translations.WLANRadioPolicy.ContainsKey($value)) {
                $value = $Translations.WLANRadioPolicy[$value]
            }
            elseif ($colName -eq 'AdminStatus' -and $Translations.APAdminStatus.ContainsKey($value)) {
                $value = $Translations.APAdminStatus[$value]
            }
            
            $wlanById[$wlanId][$colName] = $value
        }
        
        return $wlanById.Values
    }
    catch {
        $isEndOfMib = ($_.Exception.Message -like '*empty array*' -or $_.Exception.Message -like '*endOfMibView*' -or $_.Exception.Message -like '*NoSuchObject*')
        if ($isEndOfMib -and $wlanById.Count -gt 0) {
            Write-Verbose "[SNMP] End-of-MIB signal after collecting $($wlanById.Count) WLAN(s) -- treating as success."
            return $wlanById.Values
        }
        Write-Warning "Failed to query WLAN table from ${Target}: $_"
        return @()
    }
}

# ============================================================================
#  region Discovery Provider Registration
# ============================================================================

Register-DiscoveryProvider -Name 'CiscoWLC' `
    -MatchAttribute 'DiscoveryHelper.CiscoWLC' `
    -DiscoverScript {
        param($ctx)

        $items = [System.Collections.Generic.List[object]]::new()
        
        # Import SNMP module if not loaded
        if (-not (Get-Command -Name 'Get-SNMP' -ErrorAction SilentlyContinue)) {
            $scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
            $snmpModulePath = Join-Path (Split-Path $scriptDir -Parent) 'snmp\WhatsUpGoldPS.Snmp\WhatsUpGoldPS.Snmp.psd1'
            Import-Module $snmpModulePath -Force -ErrorAction Stop
        }

        # Ensure SharpSNMP library is loaded
        try {
            Import-SharpSnmpLib -ErrorAction Stop | Out-Null
        }
        catch {
            # Library already loaded or failed to load
            Write-Verbose "SharpSNMP library status: $_"
        }

        # Get credentials from context
        $cred = if ($ctx.Credential) { $ctx.Credential } else { @{} }
        $snmpVersion = if ($cred.SNMPVersion) { $cred.SNMPVersion } else { 'V2' }
        if ($snmpVersion -eq 'V3') {
            throw 'The CiscoWLC Invoke-Discovery provider does not support SNMPv3. Use Setup-CiscoWLC-Discovery.ps1 for SNMPv3 discovery.'
        }
        $snmpCommunity = if ($cred.SNMPCommunity) { $cred.SNMPCommunity } else { 'public' }
        $snmpTimeout = if ($cred.SNMPTimeout) { $cred.SNMPTimeout } else { 10000 }
        
        # Build SNMP parameter hash (v2)
        $snmpParams = @{
            Version   = $snmpVersion
            Community = $snmpCommunity
            Timeout   = $snmpTimeout
        }

        # Load MIB translations
        $translations = Get-CiscoWLCMibTranslations

        # Query system information
        $targetIP = if ($ctx.DeviceIP) { $ctx.DeviceIP } else { $ctx.DeviceName }
        Write-Verbose "Querying system info from $targetIP..."
        $sysInfo = Get-CiscoWLCSystemInfo -Target $targetIP -SNMPParams $snmpParams

        # Query Access Points
        Write-Verbose "Querying Access Points from $targetIP..."
        $aps = Get-CiscoWLCAccessPoints -Target $targetIP -SNMPParams $snmpParams -Translations $translations

        # Query Wireless Clients
        Write-Verbose "Querying Wireless Clients from $targetIP..."
        $clients = Get-CiscoWLCClients -Target $targetIP -SNMPParams $snmpParams -Translations $translations

        # Query WLANs
        Write-Verbose "Querying WLANs from $targetIP..."
        $wlans = Get-CiscoWLCWLANs -Target $targetIP -SNMPParams $snmpParams -Translations $translations

        # Build discovery items
        # Each table gets its own category for segregated display

        # System summary item
        $items.Add([PSCustomObject]@{
            Category = 'System'
            Type = 'WLC Controller'
            Name = if ($sysInfo.Name) { $sysInfo.Name } else { $ctx.DeviceName }
            Description = $sysInfo.Description
            Uptime = $sysInfo.Uptime
            Location = $sysInfo.Location
            TargetAddress = $targetIP
            TotalAPs = if ($aps) { $aps.Count } else { 0 }
            TotalClients = if ($clients) { $clients.Count } else { 0 }
            TotalWLANs = if ($wlans) { $wlans.Count } else { 0 }
        })

        # Access Point items
        if ($aps) {
            foreach ($ap in $aps) {
                $items.Add([PSCustomObject]@{
                    Category = 'AccessPoint'
                    Type = 'Cisco AP'
                    Name = if ($ap.Name) { $ap.Name } else { $ap.MacAddress }
                    MacAddress = if ($ap.MacAddress) { $ap.MacAddress } else { '' }
                    Model = if ($ap.Model) { $ap.Model } else { '' }
                    SerialNumber = if ($ap.SerialNumber) { $ap.SerialNumber } else { '' }
                    APIPAddress = if ($ap.CurrentIPAddress) { $ap.CurrentIPAddress } else { '' }
                    Location = if ($ap.Location) { $ap.Location } else { '' }
                    SoftwareVersion = if ($ap.SoftwareVersion) { $ap.SoftwareVersion } else { '' }
                    ApMode = if ($ap.ApMode) { $ap.ApMode } else { '' }
                    AdminStatus = if ($ap.AdminStatus) { $ap.AdminStatus } else { '' }
                    PowerStatus = if ($ap.PowerStatus) { $ap.PowerStatus } else { '' }
                    Uptime = if ($ap.Uptime) { $ap.Uptime } else { '' }
                    APGroupName = if ($ap.APGroupName) { $ap.APGroupName } else { '' }
                })
            }
        }
if ($clients) {
            foreach ($client in $clients) {
                $items.Add([PSCustomObject]@{
                    Category = 'WirelessClient'
                    Type = 'Wireless Client'
                    Name = if ($client.Username) { $client.Username } else { $client.MacAddress }
                    MacAddress = if ($client.MacAddress) { $client.MacAddress } else { '' }
                    ClientIPAddress = if ($client.IPAddress) { $client.IPAddress } else { '' }
                    SSID = if ($client.SSID) { $client.SSID } else { '' }
                    WLAN = if ($client.WLAN) { $client.WLAN } else { '' }
                    Status = if ($client.Status) { $client.Status } else { '' }
                    APMacAddress = if ($client.APMacAddress) { $client.APMacAddress } else { '' }
                    Protocol = if ($client.Protocol) { $client.Protocol } else { '' }
                    DeviceType = if ($client.DeviceType) { $client.DeviceType } else { '' }
                    AuthMode = if ($client.AuthMode) { $client.AuthMode } else { '' }
                    EncryptionCipher = if ($client.EncryptionCipher) { $client.EncryptionCipher } else { '' }
                    Uptime = if ($client.Uptime) { $client.Uptime } else { '' }
                    Username = if ($client.Username) { $client.Username } else { '' }
                })
            }
        }

        if ($wlans) {
            foreach ($wlan in $wlans) {
                $items.Add([PSCustomObject]@{
                    Category = 'WLAN'
                    Type = 'Wireless LAN'
                    Name = if ($wlan.ProfileName) { $wlan.ProfileName } else { "WLAN-$($wlan.WlanID)" }
                    WlanID = if ($wlan.WlanID) { $wlan.WlanID } else { '' }
                    SSID = if ($wlan.SSID) { $wlan.SSID } else { '' }
                    ProfileName = if ($wlan.ProfileName) { $wlan.ProfileName } else { '' }
                    AdminStatus = if ($wlan.AdminStatus) { $wlan.AdminStatus } else { '' }
                    SecurityAuthType = if ($wlan.SecurityAuthType) { $wlan.SecurityAuthType } else { '' }
                    RadioPolicy = if ($wlan.RadioPolicy) { $wlan.RadioPolicy } else { '' }
                    BroadcastSsid = if ($wlan.BroadcastSsid) { $wlan.BroadcastSsid } else { '' }
                    MaxAssociations = if ($wlan.MaxAssociations) { $wlan.MaxAssociations } else { '' }
                    InterfaceName = if ($wlan.InterfaceName) { $wlan.InterfaceName } else { '' }
                })
            }
        }

        return $items
    } `
    -DefaultPort 161 `
    -DefaultProtocol 'snmp' `
    -IgnoreCertErrors $true

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCA1cqCoZjJBqfsl
# NOu03FWpGbePedu6TKeX6xqTmlLyuaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBv
# woXnm6iXZnYhB1mcbcDtZk9J730IyUv4vFlfCIL9uDANBgkqhkiG9w0BAQEFAASC
# AgAVbloxb/HnlXvQjAiW8J5tBXX47V7xNMDCnWmX3CdxTBXjnBzaLmZSAR43TqzI
# 8868cGA0QFLjHv9il+E/wcdgA6vax+uDfHa88ds7EK+dDHSfvo0kjzohRGlX8rZb
# 3vjiG4K0vGKMLJTju5h87Py821HJQmLeCOD0NsYQz7U6l6bUXrvlFEnOT1q7wWT+
# HUwyg10u9L9SXAOBWuo+KHhYJy3b+70cyqsjl5ewUBipydJLvR8c/lfnnhCOnbPT
# T+MbMFSHFhFDuhIEbHuefFTiZrmtxJ/N9SCFC8qHR5NABhkhOsJjdStA5yo7Xwti
# zRwOI89Iw+aZBY/xEAPKFrRvkbnVQ/nQfIPMgy76i9TnQYiRAhI17vrBtEW6T3+2
# KOeNgN07vP3ejxzUOveIzTW7JceDh9QRUGCxafof/keuDwDwm7eYeY0QmpQPCDn0
# mgGFr622NP4+2c7T6S4pOw0qg1+UuDSk0P3HRK4jfBHhCUjoMYEJhD+n8D7x1mek
# STdUxeyjJqQupdTSNKrFdPeUP/Cd81M1NuvBT4VAqQU5iD86llpByrETSeIzIK7u
# +3BZe9FkjMsDLRdMlh9/qz1Xx0cyuahST8KHIkxUIzMSrf7nhzG0TSAr6cizukvm
# O205wFxHqq6MJwlnr3wxrMUHkppc3tayL5OKNPmO/b/B86GCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDEwMTA3NDFaMC8GCSqGSIb3DQEJBDEiBCACzVDRjxgo
# zd6rFbOxpQJvjlOdmZp4ygm+w1+TLinNyDANBgkqhkiG9w0BAQEFAASCAgCYXLvZ
# SlpLfjaKG2Iw5Ctgrsj+EXSjuyolfReLURzejMQodh6jQmTjV0u2FUl6PCkbHiso
# QcJsbplSvrc1ZPoaRnVqLIUT245gycPdkDisApjAuEmLH8KUaVRFLRtjsL5Mzsqh
# GkONBkqeVheaF+Y8YY55Ge9vD52oZO8YMcbug0NWlB6anIb8jl6Wn9l41Qq1Hthe
# 7uPIFL6jIpJov5XRFhf9ZM2UBYkjkglpl/tJWJA9OihIzt6fWPowS7qzNnVPCevK
# jjBtUPHQsN8XW8w6DHmoC6haBpWdRdgvs5u2/6taD/gVdwlqbLAwzAU9EzjYUUYB
# sWuTM1g/j6eR8PLnJAiNeDX9ariB06mYU+Zyh/W9AWtMPXu5sYfBd71a+LMxsPv0
# pJzg7PdysKeG8yEISDM+01cBvdma/TS29fqGFRErIiTHhXQdwjz9+pr7EufOUjVN
# Dhn2tRM7hrVfyYJLwFMSMLxb/1FcE4VKaO3kZbuZjPVHKrW+vaByMHUM849hCjTp
# kLzssqgfPRbXMwUyfe8lh7JhLo8SufT66Ycl5s8jusFFK98cD/y3MkupudbFriac
# MtrRMHYA4HBwaqs+8tE/p253lkSX5GtauGIsY7jEhmNNvuaJyMvvAlSVjI6QHKc8
# IKOg0KJbU5mMUdW5jbfUsP6vkObNBWaVAHBJnA==
# SIG # End signature block
