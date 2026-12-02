<#
.SYNOPSIS
    Cisco Unified Communications Manager discovery provider for dashboards and WUG SNMP monitor plans.

.DESCRIPTION
    Registers a CUCM discovery provider that uses SharpSnmpLib SNMP module
    to walk Cisco's ccmPhoneTable and derive a framework-aligned WUG monitor plan.

    The provider exposes helper functions so setup scripts can:
      - collect the full phone inventory for dashboards and exports
      - build a shared SNMPTable monitor definition for phone registration status
      - stamp useful aggregate CUCM counts onto the target WUG device

.NOTES
    Requires: DiscoveryHelpers.ps1 loaded first, WhatsUpGoldPS.Snmp module
    Encoding: UTF-8 with BOM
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

# Load WhatsUpGoldPS.Snmp module
$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
$snmpModulePath = Join-Path (Split-Path $scriptDir -Parent) 'snmp\WhatsUpGoldPS.Snmp\WhatsUpGoldPS.Snmp.psd1'
if (-not (Get-Module -Name 'WhatsUpGoldPS.Snmp')) {
    if (Test-Path $snmpModulePath) {
        Import-Module $snmpModulePath -Force -ErrorAction Stop
        Write-Verbose "[CUCM] Loaded WhatsUpGoldPS.Snmp module"
    }
    else {
        throw "WhatsUpGoldPS.Snmp module not found at: $snmpModulePath"
    }
}

# Initialize SharpSnmpLib
if (Get-Command -Name 'Import-SharpSnmpLib' -ErrorAction SilentlyContinue) {
    Import-SharpSnmpLib -ErrorAction Stop | Out-Null
    Write-Verbose "[CUCM] SharpSnmpLib initialized"
}

# ============================================================================
# Shared OctetString decoder -- used by BOTH walk paths (SharpSnmpLib + COM API)
# so that binary SNMP columns produce identical output regardless of library.
#
# Column type map (script-scope so both functions can reference it):
#   MAC  -- 6-byte OctetString -> AA:BB:CC:DD:EE:FF
#   Date -- 8/11-byte DateAndTime -> YYYY-MM-DD HH:MM:SS
#   Inet -- 4-byte IPv4 or 16-byte IPv6 OctetString -> dotted / colon notation
# ============================================================================
$script:CUCMColumnDecodeType = @{
    '2'  = 'MAC'    # PhonePhysicalAddress
    '8'  = 'Date'   # PhoneTimeLastRegistered
    '12' = 'Date'   # PhoneTimeLastError
    '15' = 'Inet'   # PhoneInetAddress
    '17' = 'Date'   # PhoneTimeLastStatusUpdt
    '21' = 'Inet'   # PhoneInetAddressIPv4
    '22' = 'Inet'   # PhoneInetAddressIPv6
}

function ConvertFrom-CUCMSnmpOctetString {
    <#
    .SYNOPSIS
        Decodes a raw byte array from a binary SNMP OctetString column into a
        human-readable string. Returns $null if the byte count is not expected
        (caller should fall back to the raw string value).
    .PARAMETER Bytes
        Raw byte array extracted from the SNMP response.
    .PARAMETER ColumnType
        One of 'MAC', 'Date', or 'Inet' (from $script:CUCMColumnDecodeType).
    #>
    param(
        [Parameter(Mandatory = $true)]
        [byte[]]$Bytes,

        [Parameter(Mandatory = $true)]
        [ValidateSet('MAC','Date','Inet')]
        [string]$ColumnType
    )

    switch ($ColumnType) {
        'MAC' {
            if ($Bytes.Count -eq 6) {
                return ($Bytes | ForEach-Object { '{0:X2}' -f $_ }) -join ':'
            }
        }
        'Date' {
            if ($Bytes.Count -ge 8) {
                $year  = ([int]$Bytes[0] -shl 8) + [int]$Bytes[1]
                $month = [int]$Bytes[2]; $day  = [int]$Bytes[3]
                $hour  = [int]$Bytes[4]; $min  = [int]$Bytes[5]; $sec = [int]$Bytes[6]
                return ('{0}-{1:D2}-{2:D2} {3:D2}:{4:D2}:{5:D2}' -f $year,$month,$day,$hour,$min,$sec)
            }
        }
        'Inet' {
            if ($Bytes.Count -eq 4) {
                return "$($Bytes[0]).$($Bytes[1]).$($Bytes[2]).$($Bytes[3])"
            }
            if ($Bytes.Count -eq 16) {
                return ([System.Net.IPAddress]::new($Bytes)).ToString()
            }
        }
    }
    return $null   # unexpected byte count -- caller uses raw string
}

# ============================================================================
# Protocol code converters for WUG COM API (CoreAsp.SnmpRqst Initialize4)
# ============================================================================
function ConvertTo-CUCMComApiAuthCode {
    param([string]$Protocol)
    $map = @{
        'None'   = 0; 'MD5'    = 1; 'SHA'    = 3; 'SHA1'   = 3
        'SHA256' = 5; 'SHA384' = 6; 'SHA512' = 7
    }
    if ($map.ContainsKey($Protocol)) { return $map[$Protocol] }
    Write-Verbose "[COM] Unknown auth protocol '$Protocol', defaulting to None (0)"
    return 0
}

function ConvertTo-CUCMComApiPrivCode {
    param([string]$Protocol)
    $map = @{
        'None'      = 0; 'DES'    = 1; '3DES'  = 2; 'TripleDES' = 2
        'AES'       = 3; 'AES128' = 3; 'AES192' = 4; 'AES256'    = 5
    }
    if ($map.ContainsKey($Protocol)) { return $map[$Protocol] }
    Write-Verbose "[COM] Unknown priv protocol '$Protocol', defaulting to None (0)"
    return 0
}

# ============================================================================
# WUG COM API walk (CoreAsp.SnmpRqst) -- fallback when SharpSnmpLib fails.
# Returns the same walkData ordered hashtable consumed by Get-CUCMPhoneInventory
# Phase 2 (instance -> column -> string value, no binary decoding needed).
# ============================================================================
function Invoke-CUCMPhoneWalkComApi {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetAddress,

        [Parameter(Mandatory = $true)]
        [hashtable]$Credential
    )

    $snmpVersion   = if ($Credential.SnmpVersion)      { [int]$Credential.SnmpVersion }        else { 2 }
    $community     = if ($Credential.Community)         { [string]$Credential.Community }       else { '' }
    $username      = if ($Credential.Username)          { [string]$Credential.Username }        else { '' }
    $context       = if ($Credential.Context)           { [string]$Credential.Context }         else { '' }
    $authProtoName = if ($Credential.AuthProtocol)      { [string]$Credential.AuthProtocol }    else { 'None' }
    $privProtoName = if ($Credential.PrivacyProtocol)   { [string]$Credential.PrivacyProtocol } else { 'None' }
    $authPassword  = if ($Credential.AuthPassword)      { [string]$Credential.AuthPassword }    else { '' }
    $privPassword  = if ($Credential.PrivacyPassword)   { [string]$Credential.PrivacyPassword } else { '' }
    $snmpPort      = if ($Credential.Port)              { [int]$Credential.Port }               else { 161 }
    $timeoutMs     = if ($Credential.TimeoutMs)         { [int]$Credential.TimeoutMs }          else { 5000 }
    $retries       = if ($null -ne $Credential.Retries) { [int]$Credential.Retries }            else { 1 }

    $authCode = ConvertTo-CUCMComApiAuthCode -Protocol $authProtoName
    $privCode = ConvertTo-CUCMComApiPrivCode -Protocol $privProtoName

    $tableBaseOid = '1.3.6.1.4.1.9.9.156.1.2.1.1'

    Write-Host "    [COM API] Connecting via CoreAsp.SnmpRqst to ${TargetAddress}..." -ForegroundColor DarkGray
    Write-Verbose "[COM] Initialize4: Target=$TargetAddress  v=$snmpVersion  Port=$snmpPort  Timeout=${timeoutMs}ms"
    if ($snmpVersion -eq 3) {
        Write-Verbose "[COM] v3: Username=$username  AuthProto=$authProtoName ($authCode)  PrivProto=$privProtoName ($privCode)"
    }

    $snmpRequest = New-Object -ComObject 'CoreAsp.SnmpRqst'
    $initResult  = $snmpRequest.Initialize4(
        $TargetAddress, $snmpVersion, $community,
        $username, $context,
        $authCode, $authPassword,
        $privCode, $privPassword
    )
    if ($initResult.Failed) {
        throw "COM API Initialize4 failed for ${TargetAddress}: $($initResult.GetErrorMsg())"
    }

    if ($snmpRequest.SetTimeoutMs($timeoutMs).Failed) { Write-Warning 'COM API: SetTimeoutMs failed (non-fatal)' }
    if ($snmpRequest.SetNumRetries($retries).Failed)  { Write-Warning 'COM API: SetNumRetries failed (non-fatal)' }
    if ($snmpRequest.SetPort($snmpPort).Failed)        { Write-Warning 'COM API: SetPort failed (non-fatal)' }

    Write-Host "    [COM API] Walking ccmPhoneEntry subtree (GetNext loop)..." -ForegroundColor DarkGray
    $walkResponse = $snmpRequest.GetNext($tableBaseOid)
    if ($walkResponse.Failed) {
        throw "COM API: Initial GetNext failed for ${TargetAddress}: $($walkResponse.GetErrorMsg())"
    }

    $walkData  = [ordered]@{}
    $walkCount = 0

    # COM API GetValue() returns binary OctetStrings as raw byte strings (Latin1-encoded).
    # Use ConvertFrom-CUCMSnmpOctetString (shared decoder) with Latin1 byte extraction.

    while (-not $walkResponse.Failed) {
        $currentOid = ([string]$walkResponse.GetOid()).TrimStart('.')
        if (-not $currentOid.StartsWith("$tableBaseOid.")) {
            Write-Verbose "[COM] OID outside subtree -- walk complete: $currentOid"
            break
        }

        $suffix = $currentOid.Substring($tableBaseOid.Length + 1)
        $dotPos = $suffix.IndexOf('.')
        if ($dotPos -ge 0) {
            $colNum   = $suffix.Substring(0, $dotPos)
            $instance = $suffix.Substring($dotPos + 1)
            $value    = ''
            try { $value = [string]$walkResponse.GetValue() } catch { $value = '' }

            # Decode binary OctetString columns using shared decoder
            $decodeType = $script:CUCMColumnDecodeType[$colNum]
            if ($decodeType) {
                $raw     = [System.Text.Encoding]::Latin1.GetBytes($value)
                $decoded = ConvertFrom-CUCMSnmpOctetString -Bytes $raw -ColumnType $decodeType
                if ($null -ne $decoded) { $value = $decoded }
            }

            if (-not $walkData.Contains($instance)) { $walkData[$instance] = @{} }
            $walkData[$instance][$colNum] = $value

            $walkCount++
            if ($walkCount % 200 -eq 0) {
                Write-Host "    [COM API] $walkCount OIDs collected ($($walkData.Count) phones)..." -ForegroundColor DarkGray
            }
            Write-Verbose "[COM] OID $walkCount : col=$colNum instance=$instance value='$value'"
        }

        $walkResponse = $snmpRequest.GetNext($currentOid)
    }

    Write-Host "    [COM API] Walk complete: $walkCount OIDs, $($walkData.Count) phone instance(s)" -ForegroundColor Green
    Write-Verbose "[COM] Walk finished. OIDs=$walkCount  Instances=$($walkData.Count)"

    return $walkData
}

function Get-CUCMPhoneColumnMap {
    [CmdletBinding()]
    param()

    return [ordered]@{
        'CUCM.PhoneIndex'              = '1.3.6.1.4.1.9.9.156.1.2.1.1.1'
        'CUCM.PhonePhysicalAddress'    = '1.3.6.1.4.1.9.9.156.1.2.1.1.2'
        'CUCM.PhoneType'               = '1.3.6.1.4.1.9.9.156.1.2.1.1.3'
        'CUCM.PhoneDescription'        = '1.3.6.1.4.1.9.9.156.1.2.1.1.4'
        'CUCM.PhoneUserName'           = '1.3.6.1.4.1.9.9.156.1.2.1.1.5'
        'CUCM.PhoneIpAddress'          = '1.3.6.1.4.1.9.9.156.1.2.1.1.6'
        'CUCM.PhoneStatus'             = '1.3.6.1.4.1.9.9.156.1.2.1.1.7'
        'CUCM.PhoneTimeLastRegistered' = '1.3.6.1.4.1.9.9.156.1.2.1.1.8'
        'CUCM.PhoneE911Location'       = '1.3.6.1.4.1.9.9.156.1.2.1.1.9'
        'CUCM.PhoneLoadID'             = '1.3.6.1.4.1.9.9.156.1.2.1.1.10'
        'CUCM.PhoneLastError'          = '1.3.6.1.4.1.9.9.156.1.2.1.1.11'
        'CUCM.PhoneTimeLastError'      = '1.3.6.1.4.1.9.9.156.1.2.1.1.12'
        'CUCM.PhoneDevicePoolIndex'    = '1.3.6.1.4.1.9.9.156.1.2.1.1.13'
        'CUCM.PhoneInetAddressType'    = '1.3.6.1.4.1.9.9.156.1.2.1.1.14'
        'CUCM.PhoneInetAddress'        = '1.3.6.1.4.1.9.9.156.1.2.1.1.15'
        'CUCM.PhoneStatusReason'       = '1.3.6.1.4.1.9.9.156.1.2.1.1.16'
        'CUCM.PhoneTimeLastStatusUpdt' = '1.3.6.1.4.1.9.9.156.1.2.1.1.17'
        'CUCM.PhoneProductTypeIndex'   = '1.3.6.1.4.1.9.9.156.1.2.1.1.18'
        'CUCM.PhoneProtocol'           = '1.3.6.1.4.1.9.9.156.1.2.1.1.19'
        'CUCM.PhoneName'               = '1.3.6.1.4.1.9.9.156.1.2.1.1.20'
        'CUCM.PhoneInetAddressIPv4'    = '1.3.6.1.4.1.9.9.156.1.2.1.1.21'
        'CUCM.PhoneInetAddressIPv6'    = '1.3.6.1.4.1.9.9.156.1.2.1.1.22'
        'CUCM.PhoneIPv4Attribute'      = '1.3.6.1.4.1.9.9.156.1.2.1.1.23'
        'CUCM.PhoneIPv6Attribute'      = '1.3.6.1.4.1.9.9.156.1.2.1.1.24'
        'CUCM.PhoneActiveLoadID'       = '1.3.6.1.4.1.9.9.156.1.2.1.1.25'
        'CUCM.PhoneUnregReason'        = '1.3.6.1.4.1.9.9.156.1.2.1.1.26'
        'CUCM.PhoneRegFailReason'      = '1.3.6.1.4.1.9.9.156.1.2.1.1.27'
    }
}

function ConvertFrom-CUCMSnmpVarBindPayload {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$PayloadXml
    )

    $result = [ordered]@{}
    if ([string]::IsNullOrWhiteSpace($PayloadXml)) {
        return $result
    }

    [xml]$xmlDoc = $PayloadXml
    $varBinds = @($xmlDoc.VarBindList.SnmpVarBind)
    foreach ($varBind in $varBinds) {
        if ($null -eq $varBind) { continue }

        $oid = [string]$varBind.sOid
        if ([string]::IsNullOrWhiteSpace($oid)) { continue }

        $hasError = "$($varBind.bHasError)" -eq 'true'
        if ($hasError) {
            $errorText = [string]$varBind.sError
            if ([string]::IsNullOrWhiteSpace($errorText)) { $errorText = 'SNMP error' }
            $result[$oid] = "N/A ($errorText)"
        }
        else {
            $result[$oid] = [string]$varBind.sValue
        }
    }

    return $result
}

function ConvertFrom-CUCMEnumValue {
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$Value,

        [Parameter(Mandatory = $true)]
        [hashtable]$Map
    )

    if ([string]::IsNullOrWhiteSpace($Value)) { return $Value }
    if ($Map.ContainsKey($Value)) { return $Map[$Value] }
    return $Value
}

function ConvertFrom-CUCMDateValue {
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$Value
    )

    if ([string]::IsNullOrWhiteSpace($Value)) { return $Value }

    if ($Value -match '^(\d{4})-(\d{1,2})-(\d{1,2}),(\d{1,2}):(\d{1,2}):(\d{1,2})') {
        try {
            return (Get-Date -Year ([int]$Matches[1]) -Month ([int]$Matches[2]) -Day ([int]$Matches[3]) -Hour ([int]$Matches[4]) -Minute ([int]$Matches[5]) -Second ([int]$Matches[6])).ToString('yyyy-MM-dd HH:mm:ss')
        }
        catch {
            return $Value
        }
    }

    return $Value
}

function Get-CUCMPhoneStatusCounts {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$PhoneRows
    )

    $counts = [ordered]@{
        total               = 0
        registered          = 0
        unregistered        = 0
        rejected            = 0
        partiallyregistered = 0
        unknown             = 0
    }

    foreach ($row in $PhoneRows) {
        $counts.total++
        $status = [string]$row.Status
        if ([string]::IsNullOrWhiteSpace($status)) {
            $status = 'unknown'
        }
        if ($counts.Contains($status)) {
            $counts[$status]++
        }
        else {
            $counts.unknown++
        }
    }

    return $counts
}

function Get-CUCMPhoneInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$DeviceName,

        [Parameter(Mandatory = $true)]
        [string]$TargetAddress,

        [Parameter(Mandatory = $true)]
        [hashtable]$Credential
    )

    $snmpVersion = if ($Credential.SnmpVersion) { [int]$Credential.SnmpVersion } else { 2 }
    $community = if ($Credential.Community) { [string]$Credential.Community } else { '' }
    $username = if ($Credential.Username) { [string]$Credential.Username } else { '' }
    $context = if ($Credential.Context) { [string]$Credential.Context } else { '' }
    $authProtocol = if ($Credential.AuthProtocol) { [string]$Credential.AuthProtocol } else { 'None' }
    $authPassword = if ($Credential.AuthPassword) { [string]$Credential.AuthPassword } else { '' }
    $privacyProtocol = if ($Credential.PrivacyProtocol) { [string]$Credential.PrivacyProtocol } else { 'None' }
    $privacyPassword = if ($Credential.PrivacyPassword) { [string]$Credential.PrivacyPassword } else { '' }
    $snmpPort = if ($Credential.Port) { [int]$Credential.Port } else { 161 }
    $timeoutMs = if ($Credential.TimeoutMs) { [int]$Credential.TimeoutMs } else { 5000 }
    $retries = if ($null -ne $Credential.Retries) { [int]$Credential.Retries } else { 1 }

    $statusMap = @{
        '1' = 'unknown'
        '2' = 'registered'
        '3' = 'unregistered'
        '4' = 'rejected'
        '5' = 'partiallyregistered'
    }
    $protocolMap = @{
        '1' = 'unknown'
        '2' = 'sccp'
        '3' = 'sip'
    }
    $addressScopeMap = @{
        '0' = 'unknown'
        '1' = 'adminOnly'
        '2' = 'controlOnly'
        '3' = 'adminAndControl'
    }

    # CcmDevFailCauseCode — used by StatusReason, UnregReason, RegFailReason
    $causeCodeMap = @{
        '0'  = 'noError'
        '1'  = 'unknown'
        '2'  = 'noEntryInDatabase'
        '3'  = 'databaseConfigurationError'
        '4'  = 'deviceNameUnresolveable'
        '5'  = 'maxDevRegReached'
        '6'  = 'connectivityError'
        '7'  = 'initializationError'
        '8'  = 'deviceInitiatedReset'
        '9'  = 'callManagerReset'
        '10' = 'authenticationError'
        '11' = 'invalidX509NameInCertificate'
        '12' = 'invalidTLSCipher'
        '13' = 'directoryNumberMismatch'
        '14' = 'malformedRegisterMsg'
        '15' = 'protocolMismatch'
        '16' = 'deviceNotActive'
        '17' = 'registrationSequenceError'
        '18' = 'keepAliveTimeout'
        '19' = 'configurationMismatch'
        '20' = 'callManagerRestart'
        '21' = 'duplicateRegistration'
        '22' = 'callManagerApplyConfig'
        '23' = 'deviceNoResponse'
        '24' = 'emsLoginFailed'
        '25' = 'phoneDnDEnabled'
        '26' = 'sourceIPAddrChanged'
        '27' = 'sourcePortChanged'
        '28' = 'registrationRevoked'
        '29' = 'fallbackInitiated'
        '30' = 'fallbackCompleted'
    }

    # ccmPhoneType (column 3) — common Cisco phone type enum values
    $phoneTypeMap = @{
        '1'   = 'otherPhone'
        '2'   = 'cisco30SPPhone'
        '3'   = 'cisco12SPPhone'
        '4'   = 'cisco12SPPlusPhone'
        '5'   = 'cisco12SPhone'
        '6'   = 'cisco30VIPPhone'
        '30'  = 'cisco7960'
        '31'  = 'cisco7940'
        '61'  = 'cisco7935'
        '72'  = 'cisco7902'
        '73'  = 'cisco7912'
        '100' = 'cisco7961'
        '104' = 'ciscoSoftPhone'
        '115' = 'cisco6921'
        '119' = 'cisco7936'
        '124' = 'cisco7911'
        '148' = 'cisco7931'
        '165' = 'cisco7921'
        '196' = 'cisco8961'
        '254' = 'cisco7925'
        '255' = 'cisco7937'
        '279' = 'cisco6961'
        '282' = 'cisco6945'
        '284' = 'cisco6941'
        '285' = 'cisco6911'
        '302' = 'cisco7841'
        '307' = 'cisco7821'
        '308' = 'cisco7861'
        '334' = 'ciscoJabber'
        '335' = 'cisco8845'
        '336' = 'cisco8865'
        '365' = 'cisco7832'
        '562' = 'cisco8832'
        '621' = 'ciscoWebexDesk'
        '683' = 'ciscoDeskPhone9800'
    }

    $columns = Get-CUCMPhoneColumnMap
    $tableBaseOid = '1.3.6.1.4.1.9.9.156.1.2.1.1'

    # Build reverse lookup: column number string -> attribute name
    $columnToName = @{}
    foreach ($attrName in $columns.Keys) {
        $colNum = $columns[$attrName].Substring($tableBaseOid.Length + 1)
        $columnToName[$colNum] = $attrName
    }

    $phoneRows = [System.Collections.ArrayList]@()

    Write-Host "  Initiating SNMP walk: $TargetAddress (v$snmpVersion, port $snmpPort, timeout ${timeoutMs}ms)" -ForegroundColor Cyan

    # ---- Phase 1: Walk ccmPhoneEntry -- SharpSnmpLib, with WUG COM API fallback ----
    $walkData   = $null
    $walkMethod = 'SharpSnmpLib'
    try {
        Write-Verbose "[SNMP] Using SharpSnmpLib for CUCM table walk"
        Write-Verbose "[SNMP] Target=$TargetAddress  Version=$snmpVersion  Port=$snmpPort  Timeout=${timeoutMs}ms"
        if ($snmpVersion -eq 3) {
            Write-Verbose "[SNMP] v3 params: Username=$username  AuthProto=$authProtocol  PrivProto=$privacyProtocol"
        }

        Write-Host "    Bulk walking ccmPhoneEntry OID tree (SharpSnmpLib)..." -ForegroundColor DarkGray

        $walkParams = @{
            Target  = $TargetAddress
            Table   = $tableBaseOid
            Port    = $snmpPort
            Timeout = $timeoutMs
        }

        if ($snmpVersion -in @(1, 2)) {
            $walkParams['Version']   = "V$snmpVersion"
            $walkParams['Community'] = $community
            if ($snmpVersion -eq 1) { $walkResult = Invoke-SNMPWalk @walkParams -ErrorAction Stop }
            else { $walkResult = Invoke-SNMPBulkWalk @walkParams -ErrorAction Stop }
        }
        else {
            $walkParams['Version']      = 'V3'
            $walkParams['Username']     = $username
            $walkParams['ContextName']  = $context
            $walkParams['AuthProtocol'] = $authProtocol
            $walkParams['PrivProtocol'] = $privacyProtocol

            if ($authPassword -is [string] -and -not [string]::IsNullOrWhiteSpace($authPassword)) {
                $walkParams['AuthPassword'] = ConvertTo-SecureString -String $authPassword -AsPlainText -Force
            }
            elseif ($authPassword -is [System.Security.SecureString]) {
                $walkParams['AuthPassword'] = $authPassword
            }

            if ($privacyPassword -is [string] -and -not [string]::IsNullOrWhiteSpace($privacyPassword)) {
                $walkParams['PrivPassword'] = ConvertTo-SecureString -String $privacyPassword -AsPlainText -Force
            }
            elseif ($privacyPassword -is [System.Security.SecureString]) {
                $walkParams['PrivPassword'] = $privacyPassword
            }

            $walkResult = Invoke-SNMPBulkWalkFriendly @walkParams -ErrorAction Stop
        }

        Write-Verbose "[SNMP] Bulk walk completed. Variables retrieved: $($walkResult.Variables.Count)"
        Write-Host "    Walk response: $($walkResult.Variables.Count) variables -- processing..." -ForegroundColor DarkGray

        # Normalise into walkData (instance -> colNum -> value)
        $walkData  = [ordered]@{}
        $walkCount = 0

        foreach ($var in $walkResult.Variables) {
            $currentOid = $var.Id.ToString().TrimStart('.')
            if (-not $currentOid.StartsWith("$tableBaseOid.")) { continue }

            $suffix = $currentOid.Substring($tableBaseOid.Length + 1)
            $dotPos = $suffix.IndexOf('.')
            if ($dotPos -lt 0) { continue }

            $colNum   = $suffix.Substring(0, $dotPos)
            $instance = $suffix.Substring($dotPos + 1)

            # Decode binary OctetString columns using shared decoder
            if ($var.Data -is [Lextm.SharpSnmpLib.OctetString]) {
                $decodeType = $script:CUCMColumnDecodeType[$colNum]
                if ($decodeType) {
                    $raw     = $var.Data.GetRaw()
                    $decoded = ConvertFrom-CUCMSnmpOctetString -Bytes $raw -ColumnType $decodeType
                    $value   = if ($null -ne $decoded) { $decoded } else { [string]$var.Data }
                }
                else {
                    $value = [string]$var.Data
                }
            }
            else {
                $value = [string]$var.Data
            }

            if (-not $walkData.Contains($instance)) { $walkData[$instance] = @{} }
            $walkData[$instance][$colNum] = $value

            $walkCount++
            if ($walkCount -le 3 -or $walkCount % 500 -eq 0) {
                Write-Verbose "[SNMP] Walk progress: $walkCount OIDs (col=$colNum instance=$instance)"
            }
        }

        Write-Host "    SharpSnmpLib walk done: $walkCount OIDs, $($walkData.Count) phone instance(s)" -ForegroundColor Green
        Write-Verbose "[SNMP] Walk finished. OIDs processed: $walkCount  Unique instances: $($walkData.Count)"
    }
    catch {
        # end-of-MIB-view produces an empty-bytes error from SharpSnmpLib — this is normal
        # SNMP termination behavior, not a real failure. If we already have data, use it.
        $isEndOfMib = ($_.Exception.Message -like '*empty array*' -or
                       $_.Exception.Message -like '*endOfMibView*' -or
                       $_.Exception.Message -like '*NoSuchObject*')

        if ($isEndOfMib -and $null -ne $walkData -and $walkData.Count -gt 0) {
            Write-Verbose "[SNMP] End-of-MIB signal received after collecting $($walkData.Count) instance(s) -- treating as success."
        }
        else {
            Write-Warning "SharpSnmpLib walk failed for ${TargetAddress}: $_ -- trying WUG COM API fallback"
            Write-Verbose "[SNMP] SharpSnmpLib error: $($_.Exception.GetType().FullName): $($_.Exception.Message)"
            $walkData = $null
            try {
                $walkData   = Invoke-CUCMPhoneWalkComApi -TargetAddress $TargetAddress -Credential $Credential
                $walkMethod = 'WUG COM API'
            }
            catch {
                Write-Warning "COM API fallback also failed for ${TargetAddress}: $_"
                Write-Verbose "[COM] Exception: $($_.Exception.GetType().FullName): $($_.Exception.Message)"
                Write-Verbose "[COM] Stack: $($_.ScriptStackTrace)"
            }
        }
    }

    # ---- Phase 2: Assemble phone rows (runs regardless of which walk method succeeded) ----
    if ($null -ne $walkData -and $walkData.Count -gt 0) {
        Write-Host "  Assembling phone rows from $($walkData.Count) instance(s) [$walkMethod]..." -ForegroundColor DarkGray

        $rowCount = 0
        foreach ($instance in $walkData.Keys) {
            $instanceData = $walkData[$instance]
            $attributes   = [ordered]@{
                'DiscoveryHelper.CUCM' = 'true'
                'CUCM.CallManager'     = $DeviceName
                'CUCM.Target'          = $TargetAddress
                'CUCM.PhoneIndex'      = $instance
            }

            foreach ($colNum in $instanceData.Keys) {
                if (-not $columnToName.ContainsKey($colNum)) { continue }
                $attrName = $columnToName[$colNum]
                if ($attrName -eq 'CUCM.PhoneIndex') { continue }
                $value = $instanceData[$colNum]

                switch ($attrName) {
                    'CUCM.PhoneStatus'             { $value = ConvertFrom-CUCMEnumValue -Value $value -Map $statusMap }
                    'CUCM.PhoneType'               { $value = ConvertFrom-CUCMEnumValue -Value $value -Map $phoneTypeMap }
                    'CUCM.PhoneProtocol'           { $value = ConvertFrom-CUCMEnumValue -Value $value -Map $protocolMap }
                    'CUCM.PhoneIPv4Attribute'      { $value = ConvertFrom-CUCMEnumValue -Value $value -Map $addressScopeMap }
                    'CUCM.PhoneIPv6Attribute'      { $value = ConvertFrom-CUCMEnumValue -Value $value -Map $addressScopeMap }
                    'CUCM.PhoneStatusReason'       { $value = ConvertFrom-CUCMEnumValue -Value $value -Map $causeCodeMap }
                    'CUCM.PhoneUnregReason'        { $value = ConvertFrom-CUCMEnumValue -Value $value -Map $causeCodeMap }
                    'CUCM.PhoneRegFailReason'      { $value = ConvertFrom-CUCMEnumValue -Value $value -Map $causeCodeMap }
                    'CUCM.PhoneTimeLastRegistered' { $value = ConvertFrom-CUCMDateValue -Value $value }
                    'CUCM.PhoneTimeLastError'      { $value = ConvertFrom-CUCMDateValue -Value $value }
                    'CUCM.PhoneTimeLastStatusUpdt' { $value = ConvertFrom-CUCMDateValue -Value $value }
                }

                $attributes[$attrName] = $value
            }

            $phoneName        = [string]$attributes['CUCM.PhoneName']
            $phoneDescription = [string]$attributes['CUCM.PhoneDescription']
            if ([string]::IsNullOrWhiteSpace($phoneName)) {
                $phoneName = "Phone-$instance"
                $attributes['CUCM.PhoneName'] = $phoneName
            }

            $displayName = $phoneName
            if (-not [string]::IsNullOrWhiteSpace($phoneDescription)) {
                $displayName = "$phoneName ($phoneDescription)"
            }

            $statusName = [string]$attributes['CUCM.PhoneStatus']
            if ([string]::IsNullOrWhiteSpace($statusName)) {
                $statusName = 'unknown'
                $attributes['CUCM.PhoneStatus'] = $statusName
            }

            [void]$phoneRows.Add([PSCustomObject]@{
                DeviceName  = $DeviceName
                Target      = $TargetAddress
                PhoneIndex  = $instance
                PhoneName   = $phoneName
                Description = $phoneDescription
                DisplayName = $displayName
                Status      = $statusName
                Attributes  = $attributes
            })

            $rowCount++
            if ($rowCount % 50 -eq 0) {
                Write-Host "    $rowCount phones assembled..." -ForegroundColor DarkGray
            }
            if ($rowCount -le 3 -or $rowCount % 100 -eq 0) {
                Write-Verbose "[SNMP] Row $rowCount : $phoneName  Status=$statusName  IP=$($attributes['CUCM.PhoneIpAddress'])"
            }
        }

        $phoneColor = if ($rowCount -gt 0) { 'Green' } else { 'Yellow' }
        Write-Host "  Done: $rowCount phone row(s) assembled" -ForegroundColor $phoneColor
        Write-Verbose "[SNMP] Total phone rows built: $rowCount"
    }
    else {
        Write-Warning "No phone data returned from SNMP walk for ${TargetAddress}"
    }

    return @($phoneRows)
}

function New-CUCMDiscoveryPlanFromPhoneInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [int]$DeviceId,

        [Parameter(Mandatory = $true)]
        [string]$DeviceName,

        [Parameter(Mandatory = $true)]
        [string]$TargetAddress,

        [Parameter(Mandatory = $true)]
        [object[]]$PhoneRows
    )

    if (-not $PhoneRows -or $PhoneRows.Count -eq 0) {
        return @()
    }

    $columns = Get-CUCMPhoneColumnMap
    $counts = Get-CUCMPhoneStatusCounts -PhoneRows $PhoneRows
    $attributes = [ordered]@{
        'DiscoveryHelper.CUCM' = 'true'
        'CUCM.Target' = $TargetAddress
        'CUCM.PhoneCount' = [string]$counts.total
        'CUCM.PhoneRegisteredCount' = [string]$counts.registered
        'CUCM.PhoneUnregisteredCount' = [string]$counts.unregistered
        'CUCM.PhoneRejectedCount' = [string]$counts.rejected
        'CUCM.PhonePartiallyRegisteredCount' = [string]$counts.partiallyregistered
        'CUCM.PhoneUnknownCount' = [string]$counts.unknown
        'CUCM.PhoneStatusSummary' = "registered=$($counts.registered); unregistered=$($counts.unregistered); rejected=$($counts.rejected); partiallyregistered=$($counts.partiallyregistered); unknown=$($counts.unknown)"
        'CUCM.InventoryTimestamp' = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    }

    $monitorParams = @{
        SnmpTableDiscOID = $columns['CUCM.PhoneIndex']
        SnmpTableDiscOperator = 'gt'
        SnmpTableDiscValue = '0'
        SnmpTableDiscCommentOID = $columns['CUCM.PhoneName']
        SnmpTableDiscIndexOID = $columns['CUCM.PhoneIndex']
        SnmpTableDiscCreates = 'true'
        SnmpTableMonitoredOID = $columns['CUCM.PhoneStatus']
        SnmpTableMonitorOperator = 'constant'
        SnmpTableMonitoredValue = '2'
        SnmpTableMonitorUpIfMatch = 'upifmatch'
    }

    $item = New-DiscoveredItem `
        -Name "CUCM Phone Registration Status [$DeviceName]" `
        -ItemType 'ActiveMonitor' `
        -MonitorType 'SNMPTable' `
        -MonitorParams $monitorParams `
        -UniqueKey "CUCM:${TargetAddress}:monitor:registration" `
        -DeviceId $DeviceId `
        -Attributes $attributes `
        -Tags @('cucm', 'snmp', 'phone-registration')

    return @($item)
}

Register-DiscoveryProvider -Name 'CUCM' `
    -MatchAttribute 'DiscoveryHelper.CUCM' `
    -AuthType 'BasicAuth' `
    -DefaultPort 161 `
    -DefaultProtocol 'snmp' `
    -IgnoreCertErrors $false `
    -DiscoverScript {
        param($ctx)

        $credential = $ctx.Credential
        if (-not $credential) {
            Write-Warning 'CUCM: No SNMP settings supplied.'
            return @()
        }

        $targetAddress = if ($credential.Address) { [string]$credential.Address } else { [string]$ctx.DeviceIP }
        if ([string]::IsNullOrWhiteSpace($targetAddress)) {
            Write-Warning 'CUCM: No target address supplied.'
            return @()
        }

        $phoneRows = Get-CUCMPhoneInventory -DeviceName $ctx.DeviceName -TargetAddress $targetAddress -Credential $credential
        return (New-CUCMDiscoveryPlanFromPhoneInventory -DeviceId $ctx.DeviceId -DeviceName $ctx.DeviceName -TargetAddress $targetAddress -PhoneRows $phoneRows)
    }

# ---- END OF SCRIPT (do not remove this line or the closing braces above)
# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCCmlm+081J/yA40
# Cey6/r5xDwQsXlCrngaC7+Ihw2rex6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBW
# Yv+RBwK/xg/zN5Q+yd2/8xjtGo7Nb0bv10DuBKv85zANBgkqhkiG9w0BAQEFAASC
# AgCKoFW1aH4Yv6qVnlPfaoLVv4zD8s1PW1XuSfza3HKH8py86nf9tRPO1IwQhW0+
# YS/Rbfvrtji64I+zYGbb7qqCg/DY3JtsRIYAQkPmmGf9LHTJ4QPSfElViJY70oZ+
# dmbu41YtEqmzVHCDWI3+fBCYCeEs/t6qUUi5bPC2bmpZQj9WHZ3on9rSyb0hdbFe
# CVy+CdgFgKAeqM2417RFldzlINmXdaOj+R5yrDXLJIZQhqTEvVxAR3dNEPOASCfw
# aVRbh3MdrEm9HerZwvjKiSxka7saDJjOustTU7sqQ5v6E3xV6/3xUco9VfaSdEZW
# xD3/jFT1RQt/Z9X21vr1G7ZAPQys0kL15TAY4mS3jITdjkO3+m8wdHk3xw3iddOa
# k66iMxwmkfbYcRj2XK5p4EkvxkQmU0/dsH+8gEVpOMys0EID9cQAGZqeynZ25QYL
# L6CGdjmMBzy+Br+Rt+wi1oVnlM222hKt+ohdk4iNEIKB2hV9IiNwJ07lscaYbrFv
# XLe+hVcKjElqCIPGngSCyiGvF2NZYPS9qtIVQaX4HK932y13rGswU6H7EM+ssAX0
# Y/p8/kIRX1adG3VEezj+l4MSvoOfbyguW1x2wcV5kOkdgwN4SnZvhoMUmq6YLrwb
# 8laPYV3UBT9PzlKmQtKtxxZjznzXsVO9PGBnteaMrK57AKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDExMjQ2MzVaMC8GCSqGSIb3DQEJBDEiBCBQJNrzSKBa
# 3f4Vy5qBJA91SEDNX51Mz5zeeKB9lWcodjANBgkqhkiG9w0BAQEFAASCAgCZCb0u
# AxiB+Oo0Rmq39hfA5Np9CnJeVDf5erazRL29VQk8+oZx0SZ5pj82se8hpjFC8aY3
# cIwoXD7jzxml8uK1mc4unuwLTRqtplm+JBaM1kw4hPJ8n920ADrLgBxgyxDKzW0p
# rqdmYtysBPpD9F0ju6Ki3zzA4OmIBMM/WwFv54NwwUOHTi+JptQ3Tmsb8syfD4UG
# fpb7aqEY7FOZAXrlEvoy3hUonAw3Ilc74EA2i4B3w7Baa76tbh2uU0EA8bTuGKZq
# eqX90ayUk5shCgOw6I+BCT0WUkoQVkOTJ/CuD6cJzLJfAts9fec5upiaBWfMRFgr
# Py+6qGIgVZIJZ6PKh7nuejz64Tq8IXkfacmTIkAbgPdi7sg7q/kXsP6ZAf/oOmk/
# YG6tUJDqnDUHeYD6z0NKWf39p8d4Cti4p2d195MbvhMDIr61xV4us7/wCmfQKTdJ
# mJIoIf1jXtP3lURCqyopz3MliAgBQcH22Z735yiLdi6C0wjFthJ0TSXjRC9WOqT1
# w2MAGUP052IwRNj61WBYfc+dm7m8sQQkVOwi/glgkJ1TUMIGbzRh7qVc9wewPAZN
# siY8Hd8jMA5wibXG3PaaataNS9gS/FHTfujnbQI79/ZuztIFig5oh+YR7pw8+jIn
# cLcZVsO8z1J+ZUGkvQvAcMRB+DC9R3oAGrJb5w==
# SIG # End signature block
