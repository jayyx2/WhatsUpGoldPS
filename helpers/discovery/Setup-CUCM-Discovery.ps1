<#
.SYNOPSIS
    CUCM phone inventory discovery, dashboard generation, and optional WUG monitor sync.

.DESCRIPTION
    Uses the WhatsUp Gold SNMP COM API to walk Cisco's ccmPhoneTable on one or
    more CUCM servers. The script keeps two outputs separate:

      - inventory rows for dashboards, exports, and console review
      - a framework-aligned WUG monitor plan for shared SNMPTable phone status
        monitoring plus aggregate CUCM count attributes on the device

    Actions:
      PushToWUG       Create or reuse WUG devices and SNMP credentials, then sync monitors.
      ExportJSON      Export phone inventory plus monitor-plan metadata to JSON.
      ExportCSV       Export phone inventory rows to CSV.
      ShowTable       Show a concise phone table in the console.
      Dashboard       Generate one HTML report per CUCM target.
      DashboardAndPush Generate dashboards, then push the monitor plan to WUG.
      None            Discover only.

.PARAMETER Target
    One or more CUCM IP addresses or hostnames.

.PARAMETER Action
    What to do after discovery.

.PARAMETER SnmpVersion
    SNMP version to use with Initialize4. Valid values: 1, 2, 3.

.PARAMETER Community
    Read community for SNMP v1/v2.

.PARAMETER SnmpUsername
    SNMP v3 username.

.PARAMETER SnmpContext
    SNMP v3 context.

.PARAMETER SnmpAuthProtocol
    SNMP v3 auth protocol. Valid values: 'None', 'MD5', 'SHA', 'SHA1', 'SHA256', 'SHA384', 'SHA512'.

.PARAMETER SnmpAuthPassword
    SNMP v3 auth password.

.PARAMETER SnmpPrivacyProtocol
    SNMP v3 privacy protocol. Valid values: 'None', 'DES', '3DES', 'TripleDES', 'AES', 'AES128', 'AES192', 'AES256'.

.PARAMETER SnmpPrivacyPassword
    SNMP v3 privacy password.

.PARAMETER SnmpPort
    SNMP port. Default: 161.

.PARAMETER TimeoutMs
    SNMP timeout in milliseconds. Default: 5000.

.PARAMETER Retries
    SNMP retry count. Default: 1.

.PARAMETER VaultName
    Optional DPAPI vault bundle name for SNMP settings. Default: CUCM.Snmp.

.PARAMETER WUGServer
    Optional WhatsUp Gold server address for PushToWUG actions.

.PARAMETER WUGCredential
    Optional WhatsUp Gold credential for PushToWUG actions.

.PARAMETER DeviceGroupId
    Optional WUG device group for newly created devices. Default: 0.

.PARAMETER PollingIntervalSeconds
    Polling interval for WUG active monitors. Default: 300.

.PARAMETER OutputPath
    Output directory for exports and dashboards.

.PARAMETER SkipDashboardDeployment
    Do not copy the generated dashboard to a local WUG installation.

.PARAMETER PlanOutputPath
    Optional CLIXML monitor plan for the discovery runner.

.PARAMETER CollectCredentialsOnly
    Resolve and save missing SNMP credentials without running discovery.

.PARAMETER NonInteractive
    Suppress prompts. Requires direct SNMP parameters or a saved vault bundle.

.EXAMPLE
    .\Setup-CUCM-Discovery.ps1 -Target 192.168.75.33,192.168.75.34 -Action Dashboard

.EXAMPLE
    .\Setup-CUCM-Discovery.ps1 -Target 192.168.75.33 -SnmpVersion 2 -Community public -Action PushToWUG -NonInteractive

.NOTES
    Requires: PowerShell 5.1+, WhatsUpGoldPS.Snmp module (SharpSnmpLib).
    Encoding: UTF-8 with BOM
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [string[]]$Target,

    [ValidateSet('PushToWUG', 'ExportJSON', 'ExportCSV', 'ShowTable', 'Dashboard', 'DashboardAndPush', 'None')]
    [string]$Action,

    [ValidateSet(1, 2, 3)]
    [int]$SnmpVersion = 2,

    [string]$Community,

    [string]$SnmpUsername,

    [string]$SnmpContext,

    [ValidateSet('None', 'MD5', 'SHA', 'SHA1', 'SHA256', 'SHA384', 'SHA512')]
    [string]$SnmpAuthProtocol = 'SHA',

    [string]$SnmpAuthPassword,

    [ValidateSet('None', 'DES', '3DES', 'TripleDES', 'AES', 'AES128', 'AES192', 'AES256')]
    [string]$SnmpPrivacyProtocol = 'AES128',

    [string]$SnmpPrivacyPassword,

    [int]$SnmpPort = 161,

    [int]$TimeoutMs = 5000,

    [int]$Retries = 1,

    [Alias('SnmpProfile')]
    [string]$VaultName = 'CUCM.Snmp',

    [string]$WUGServer,

    [PSCredential]$WUGCredential,

    [int]$DeviceGroupId = 0,

    [ValidateRange(60, 86400)]
    [int]$PollingIntervalSeconds = 300,

    [string]$OutputPath,

    [string]$PlanOutputPath,

    [switch]$CollectCredentialsOnly,

    [switch]$SkipDashboardDeployment,

    [switch]$NonInteractive
)

$script:InputSnmpVersionSpecified = $PSBoundParameters.ContainsKey('SnmpVersion')
$script:InputSnmpAuthProtocolSpecified = $PSBoundParameters.ContainsKey('SnmpAuthProtocol')
$script:InputSnmpPrivacyProtocolSpecified = $PSBoundParameters.ContainsKey('SnmpPrivacyProtocol')

function ConvertTo-CUCMPlainText {
    [CmdletBinding()]
    param(
        [Parameter()]
        $Value
    )

    if ($null -eq $Value) { return '' }

    # Handle both SecureString and plain string inputs
    if ($Value -is [System.Security.SecureString]) {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
        try {
            return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr)
        }
        finally {
            [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        }
    }
    else {
        return [string]$Value
    }
}

function ConvertTo-CUCMSecureString {
    [CmdletBinding()]
    param(
        [Parameter()]
        [string]$Value
    )

    if ([string]::IsNullOrEmpty($Value)) {
        $empty = New-Object System.Security.SecureString
        $empty.MakeReadOnly()
        return $empty
    }

    return (ConvertTo-SecureString -String $Value -AsPlainText -Force)
}

function ConvertTo-WUGAuthProtocolCode {
    <#
    .SYNOPSIS
        Converts friendly SNMP auth protocol names to WUG numeric codes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Protocol
    )

    $map = @{
        'None' = '0'
        'MD5' = '1'
        'SHA' = '3'
        'SHA1' = '3'
        'SHA256' = '5'
        'SHA384' = '6'
        'SHA512' = '7'
    }

    if ($map.ContainsKey($Protocol)) {
        return $map[$Protocol]
    }

    throw "Unsupported SNMP auth protocol '$Protocol' for WUG. Supported: $($map.Keys -join ', ')"
}

function ConvertTo-WUGPrivProtocolCode {
    <#
    .SYNOPSIS
        Converts friendly SNMP privacy protocol names to WUG numeric codes.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]
        [string]$Protocol
    )

    $map = @{
        'None' = '0'
        'DES' = '1'
        '3DES' = '2'
        'TripleDES' = '2'
        'AES' = '3'
        'AES128' = '3'
        'AES192' = '4'
        'AES256' = '5'
    }

    if ($map.ContainsKey($Protocol)) {
        return $map[$Protocol]
    }

    throw "Unsupported SNMP privacy protocol '$Protocol' for WUG. Supported: $($map.Keys -join ', ')"
}

function Get-CUCMDashboardRows {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [object[]]$PhoneRows
    )

    $rows = @()
    foreach ($row in $PhoneRows) {
        $attrs = $row.Attributes
        $rows += [PSCustomObject]@{
            CallManager      = $row.DeviceName
            PhoneName        = $attrs['CUCM.PhoneName']
            Description      = $attrs['CUCM.PhoneDescription']
            UserName         = $attrs['CUCM.PhoneUserName']
            Status           = $attrs['CUCM.PhoneStatus']
            Protocol         = $attrs['CUCM.PhoneProtocol']
            IPAddress        = $attrs['CUCM.PhoneIpAddress']
            IPv4Address      = $attrs['CUCM.PhoneInetAddressIPv4']
            MACAddress       = $attrs['CUCM.PhonePhysicalAddress']
            LastRegistered   = $attrs['CUCM.PhoneTimeLastRegistered']
            LastStatusUpdate = $attrs['CUCM.PhoneTimeLastStatusUpdt']
            LoadID           = $attrs['CUCM.PhoneLoadID']
            Target           = $attrs['CUCM.Target']
        }
    }

    return $rows
}

function Get-CUCMResolvedSnmpSettings {
    [CmdletBinding()]
    param()

    $saved = $null
    if ($VaultName) {
        try {
            $saved = Get-DiscoveryCredential -Name $VaultName -ErrorAction Stop
        }
        catch {
            if ($_.Exception.Message -ne "Credential '$VaultName' not found in vault.") { throw }
        }
    }

    if ($saved) {
        $saved = ConvertFrom-DiscoverySnmpCredential -Stored $saved
        $savedVersion = if ($saved.ContainsKey('SnmpVersion')) { [string]$saved['SnmpVersion'] } else { '2' }
        $savedAuth = if ($savedVersion -eq '3') { 'SNMP v3' } else { "SNMP v$savedVersion" }

        if ($script:InputSnmpVersionSpecified -and [int]$savedVersion -ne [int]$SnmpVersion) {
            throw "Vault credential '$VaultName' contains $savedAuth settings, not SNMP v$SnmpVersion. Select a different vault name; the existing credential was not changed."
        }
        elseif ($NonInteractive -or $Action) {
            Write-Host "  Vault: $VaultName" -ForegroundColor DarkGray
            Write-Host "  Found: $savedAuth settings" -ForegroundColor Green
            Write-Host '  Using existing credential.' -ForegroundColor Green
        }
        else {
            Write-Host "  Vault: $VaultName" -ForegroundColor DarkGray
            Write-Host "  Found: $savedAuth settings" -ForegroundColor Green

            $savedChoice = Read-Host -Prompt '  Use existing? [Y]es / [R]eset / [N]o skip'
            switch -Regex ($savedChoice) {
                '^[Rr]' {
                    Write-Host '  Removing old credential...' -ForegroundColor Yellow
                    Remove-DiscoveryCredential -Name $VaultName -Confirm:$false -ErrorAction SilentlyContinue
                    $saved = $null
                }
                '^[Nn]' {
                    Write-Host '  Skipped.' -ForegroundColor DarkGray
                    return $null
                }
                default {
                    Write-Host '  Using existing credential.' -ForegroundColor Green
                }
            }
        }
    }

    $resolvedVersion = $SnmpVersion
    if ($saved -and $saved.ContainsKey('SnmpVersion') -and -not $script:InputSnmpVersionSpecified) {
        $resolvedVersion = [int]$saved['SnmpVersion']
    }

    $resolvedCommunity = $Community
    if ([string]::IsNullOrWhiteSpace($resolvedCommunity) -and $saved -and $saved.ContainsKey('Community')) {
        $resolvedCommunity = [string]$saved['Community']
    }

    $resolvedUsername = $SnmpUsername
    if ([string]::IsNullOrWhiteSpace($resolvedUsername) -and $saved -and $saved.ContainsKey('Username')) {
        $resolvedUsername = [string]$saved['Username']
    }

    $resolvedContext = $SnmpContext
    if ([string]::IsNullOrWhiteSpace($resolvedContext) -and $saved -and $saved.ContainsKey('Context')) {
        $resolvedContext = [string]$saved['Context']
    }

    $resolvedAuthProtocol = $SnmpAuthProtocol
    if ($saved -and $saved.ContainsKey('AuthProtocol') -and -not $script:InputSnmpAuthProtocolSpecified) {
        $resolvedAuthProtocol = [string]$saved['AuthProtocol']
    }

    $resolvedPrivacyProtocol = $SnmpPrivacyProtocol
    if ($saved -and $saved.ContainsKey('PrivacyProtocol') -and -not $script:InputSnmpPrivacyProtocolSpecified) {
        $resolvedPrivacyProtocol = [string]$saved['PrivacyProtocol']
    }

    $resolvedAuthPassword = ConvertTo-CUCMPlainText $SnmpAuthPassword
    if ([string]::IsNullOrWhiteSpace($resolvedAuthPassword) -and $saved -and $saved.ContainsKey('AuthPassword')) {
        $resolvedAuthPassword = [string]$saved['AuthPassword']
    }

    $resolvedPrivacyPassword = ConvertTo-CUCMPlainText $SnmpPrivacyPassword
    if ([string]::IsNullOrWhiteSpace($resolvedPrivacyPassword) -and $saved -and $saved.ContainsKey('PrivacyPassword')) {
        $resolvedPrivacyPassword = [string]$saved['PrivacyPassword']
    }

    if ($resolvedVersion -in @(1, 2) -and [string]::IsNullOrWhiteSpace($resolvedCommunity)) {
        if ($NonInteractive) {
            throw 'SNMP community is required for non-interactive SNMP v1/v2 discovery.'
        }
        $communitySecure = Read-Host -AsSecureString -Prompt 'SNMP read community'
        $resolvedCommunity = ConvertTo-CUCMPlainText $communitySecure
        if ([string]::IsNullOrWhiteSpace($resolvedCommunity)) { throw 'SNMP community is required.' }
    }

    if ($resolvedVersion -eq 3) {
        if ([string]::IsNullOrWhiteSpace($resolvedUsername)) {
            if ($NonInteractive) {
                throw 'SNMP v3 username is required for non-interactive discovery.'
            }
            $resolvedUsername = Read-Host -Prompt 'SNMP v3 username'
            if ([string]::IsNullOrWhiteSpace($resolvedUsername)) { throw 'SNMP v3 username is required.' }
        }

        # Prompt for auth protocol if not explicitly specified and no vault value
        if (-not $script:InputSnmpAuthProtocolSpecified -and -not $saved -and -not $NonInteractive) {
            Write-Host ''
            Write-Host '  Authentication protocol:' -ForegroundColor Cyan
            Write-Host '    [1] SHA / SHA1 (default)' -ForegroundColor White
            Write-Host '    [2] SHA256' -ForegroundColor White
            Write-Host '    [3] SHA512' -ForegroundColor White
            Write-Host '    [4] MD5' -ForegroundColor White
            Write-Host '    [5] None (no authentication)' -ForegroundColor White
            $authChoice = Read-Host -Prompt '  Choice [default: 1]'
            $resolvedAuthProtocol = switch ($authChoice) {
                '2' { 'SHA256' }
                '3' { 'SHA512' }
                '4' { 'MD5' }
                '5' { 'None' }
                default { 'SHA' }
            }
        }

        if ($resolvedAuthProtocol -notin @('None', '0', '') -and [string]::IsNullOrWhiteSpace($resolvedAuthPassword)) {
            if ($NonInteractive) {
                throw 'SNMP v3 auth password is required when SnmpAuthProtocol is set.'
            }
            $resolvedAuthPassword = ConvertTo-CUCMPlainText (Read-Host -AsSecureString -Prompt 'SNMP v3 auth password')
            if ([string]::IsNullOrWhiteSpace($resolvedAuthPassword)) { throw 'SNMP v3 auth password is required.' }
        }

        # Prompt for privacy protocol if not explicitly specified and no vault value
        if (-not $script:InputSnmpPrivacyProtocolSpecified -and -not $saved -and -not $NonInteractive) {
            Write-Host ''
            Write-Host '  Privacy protocol:' -ForegroundColor Cyan
            Write-Host '    [1] AES / AES128 (default)' -ForegroundColor White
            Write-Host '    [2] AES256' -ForegroundColor White
            Write-Host '    [3] DES' -ForegroundColor White
            Write-Host '    [4] None (no encryption)' -ForegroundColor White
            $privChoice = Read-Host -Prompt '  Choice [default: 1]'
            $resolvedPrivacyProtocol = switch ($privChoice) {
                '2' { 'AES256' }
                '3' { 'DES' }
                '4' { 'None' }
                default { 'AES128' }
            }
        }

        if ($resolvedPrivacyProtocol -notin @('None', '0', '') -and [string]::IsNullOrWhiteSpace($resolvedPrivacyPassword)) {
            if ($NonInteractive) {
                throw 'SNMP v3 privacy password is required when SnmpPrivacyProtocol is set.'
            }
            $resolvedPrivacyPassword = ConvertTo-CUCMPlainText (Read-Host -AsSecureString -Prompt 'SNMP v3 privacy password')
            if ([string]::IsNullOrWhiteSpace($resolvedPrivacyPassword)) { throw 'SNMP v3 privacy password is required.' }
        }
        if ($resolvedAuthProtocol -in @('None', '0', '') -and $resolvedPrivacyProtocol -notin @('None', '0', '')) {
            throw 'SNMPv3 privacy requires authentication.'
        }
    }
    else {
        # For SNMP v1/v2, ignore all v3-only settings.
        $resolvedUsername = ''
        $resolvedContext = ''
        $resolvedAuthProtocol = 0
        $resolvedAuthPassword = ''
        $resolvedPrivacyProtocol = 0
        $resolvedPrivacyPassword = ''
    }

    $settings = [ordered]@{
        SnmpVersion = $resolvedVersion
        Community = $resolvedCommunity
        Username = $resolvedUsername
        Context = $resolvedContext
        AuthProtocol = $resolvedAuthProtocol
        AuthPassword = $resolvedAuthPassword
        PrivacyProtocol = $resolvedPrivacyProtocol
        PrivacyPassword = $resolvedPrivacyPassword
        Port = $SnmpPort
        TimeoutMs = $TimeoutMs
        Retries = $Retries
    }

    Write-Verbose "[SNMP Settings Resolved] Version: $resolvedVersion  Community: $(if([string]::IsNullOrWhiteSpace($resolvedCommunity)) { '(empty)' } else { '*****' })  Port: $SnmpPort  Timeout: ${TimeoutMs}ms  Retries: $Retries"
    if ($resolvedVersion -eq 3) {
        Write-Verbose "[SNMP v3] Username: $(if([string]::IsNullOrWhiteSpace($resolvedUsername)) { '(empty)' } else { $resolvedUsername })  Context: $(if([string]::IsNullOrWhiteSpace($resolvedContext)) { '(empty)' } else { $resolvedContext })  AuthProtocol: $resolvedAuthProtocol  PrivacyProtocol: $resolvedPrivacyProtocol"
    }

    if (-not $NonInteractive -and $VaultName -and -not $saved) {
        $fields = [ordered]@{
            SnmpVersion = ConvertTo-CUCMSecureString -Value ([string]$settings.SnmpVersion)
        }

        if ([int]$settings.SnmpVersion -in @(1, 2)) {
            if (-not [string]::IsNullOrWhiteSpace($settings.Community)) {
                $fields['Community'] = ConvertTo-CUCMSecureString -Value $settings.Community
            }
        }
        else {
            if (-not [string]::IsNullOrWhiteSpace($settings.Username)) {
                $fields['Username'] = ConvertTo-CUCMSecureString -Value $settings.Username
            }
            if (-not [string]::IsNullOrWhiteSpace($settings.Context)) {
                $fields['Context'] = ConvertTo-CUCMSecureString -Value $settings.Context
            }

            $fields['AuthProtocol'] = ConvertTo-CUCMSecureString -Value ([string]$settings.AuthProtocol)
            $fields['PrivacyProtocol'] = ConvertTo-CUCMSecureString -Value ([string]$settings.PrivacyProtocol)

            if (-not [string]::IsNullOrWhiteSpace($settings.AuthPassword)) {
                $fields['AuthPassword'] = ConvertTo-CUCMSecureString -Value $settings.AuthPassword
            }
            if (-not [string]::IsNullOrWhiteSpace($settings.PrivacyPassword)) {
                $fields['PrivacyPassword'] = ConvertTo-CUCMSecureString -Value $settings.PrivacyPassword
            }
        }

        Save-DiscoveryCredential -Name $VaultName -Fields $fields -Description 'CUCM SNMP settings' -Force | Out-Null
    }

    return $settings
}

function New-CUCMBatchAttributeBody {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [hashtable]$Attributes
    )

    $items = @()
    foreach ($name in $Attributes.Keys) {
        $items += @{ op = 'add'; name = $name; value = [string]$Attributes[$name] }
    }

    return (@{ items = $items } | ConvertTo-Json -Depth 6)
}

function Export-CUCMInventoryJson {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$Path,

        [Parameter(Mandatory = $true)]
        [hashtable]$DevicePlan
    )

    $inventoryRows = @()
    $monitorPlan = @()
    $summaries = @()

    foreach ($device in $DevicePlan.Values) {
        $inventoryRows += @(Get-CUCMDashboardRows -PhoneRows @($device.PhoneRows))
        $monitorPlan += @(New-CUCMDiscoveryPlanFromPhoneInventory -DeviceId 0 -DeviceName $device.Name -TargetAddress $device.IP -PhoneRows @($device.PhoneRows))
        $summaries += [PSCustomObject]@{
            DeviceName = $device.Name
            Target = $device.IP
            Phones = $device.Summary.total
            Registered = $device.Summary.registered
            Unregistered = $device.Summary.unregistered
            Rejected = $device.Summary.rejected
            PartiallyRegistered = $device.Summary.partiallyregistered
            Unknown = $device.Summary.unknown
        }
    }

    $payload = [PSCustomObject]@{
        GeneratedAt = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
        Targets = $Target
        Summary = $summaries
        Inventory = $inventoryRows
        MonitorPlan = $monitorPlan
    }

    $payload | ConvertTo-Json -Depth 8 | Set-Content -Path $Path
}

function Import-CUCMWUGModule {
    [CmdletBinding()]
    param()

    if (Get-Command -Name 'Get-WUGDevice' -ErrorAction SilentlyContinue) {
        return
    }

    $repoRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
    $repoPsd1 = Join-Path $repoRoot 'WhatsUpGoldPS.psd1'
    if (Test-Path $repoPsd1) {
        Import-Module $repoPsd1 -Force -ErrorAction Stop
    }
    else {
        Import-Module WhatsUpGoldPS -ErrorAction Stop
    }
}

function Get-CUCMSnmpCredentialName {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetAddress,

        [Parameter(Mandatory = $true)]
        [hashtable]$SnmpSettings
    )

    return "CUCM SNMP [$TargetAddress] v$($SnmpSettings.SnmpVersion)"
}

function Ensure-CUCMSnmpCredential {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [string]$TargetAddress,

        [Parameter(Mandatory = $true)]
        [hashtable]$SnmpSettings
    )

    $credentialType = switch ([int]$SnmpSettings.SnmpVersion) {
        1 { 'snmpV1' }
        2 { 'snmpV2' }
        3 { 'snmpV3' }
        default { throw "Unsupported SNMP version '$($SnmpSettings.SnmpVersion)' for WUG push." }
    }

    $credentialName = Get-CUCMSnmpCredentialName -TargetAddress $TargetAddress -SnmpSettings $SnmpSettings
    $existing = @(Get-WUGCredential -SearchValue $credentialName -Type $credentialType -View basic -ErrorAction Stop | Where-Object { $_.name -eq $credentialName })
    if ($existing.Count -gt 1) { throw "More than one WUG credential is named '$credentialName'." }
    if ($existing.Count -eq 1) {
        return $existing[0]
    }

    switch ($credentialType) {
        'snmpV1' {
            return (Add-WUGCredential -Name $credentialName -Type snmpV1 -SnmpReadCommunity $SnmpSettings.Community -Confirm:$false -ErrorAction Stop)
        }
        'snmpV2' {
            return (Add-WUGCredential -Name $credentialName -Type snmpV2 -SnmpReadCommunity $SnmpSettings.Community -Confirm:$false -ErrorAction Stop)
        }
        'snmpV3' {
            if ([string]::IsNullOrWhiteSpace($SnmpSettings.Username) -or [string]::IsNullOrWhiteSpace($SnmpSettings.AuthPassword)) {
                throw 'PushToWUG requires SNMPv3 username and auth password so a WUG credential can be created.'
            }

            # Convert friendly protocol names to WUG numeric codes
            $authProtocol = ConvertTo-WUGAuthProtocolCode -Protocol $SnmpSettings.AuthProtocol
            $encryptProtocol = ConvertTo-WUGPrivProtocolCode -Protocol $SnmpSettings.PrivacyProtocol

            return (Add-WUGCredential -Name $credentialName -Type snmpV3 `
                -SnmpV3Username $SnmpSettings.Username `
                -SnmpV3Context $SnmpSettings.Context `
                -SnmpV3AuthPassword $SnmpSettings.AuthPassword `
                -SnmpV3AuthProtocol $authProtocol `
                -SnmpV3EncryptPassword $SnmpSettings.PrivacyPassword `
                -SnmpV3EncryptProtocol $encryptProtocol `
                -Confirm:$false -ErrorAction Stop)
        }
    }
}

function Get-CUCMCredentialIdentifier {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        $CredentialObject
    )

    if ($null -eq $CredentialObject) {
        throw 'WUG credential creation failed (returned null). Check that the WUG server is reachable and credentials are valid.'
    }
    if ($CredentialObject.PSObject.Properties['resourceId']) { return [string]$CredentialObject.resourceId }
    if ($CredentialObject.PSObject.Properties['id']) { return [string]$CredentialObject.id }
    throw 'Could not determine the WUG credential identifier.'
}

function Push-CUCMPlanToWUG {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [System.Collections.IDictionary]$DevicePlan,

        [Parameter(Mandatory = $true)]
        [hashtable]$SnmpSettings
    )

    foreach ($targetAddress in $Target) {
        if (-not $DevicePlan.Contains($targetAddress) -or -not @($DevicePlan[$targetAddress].PhoneRows | Where-Object { $null -ne $_ }).Count) {
            throw "CUCM discovery produced no phone inventory for '$targetAddress'; no WUG push was started."
        }
    }
    if (-not $DevicePlan.Count) { throw 'No CUCM inventory was discovered; no WUG push was started.' }
    if (-not $PSCmdlet.ShouldProcess(($Target -join ', '), 'Sync CUCM devices, credentials, and monitors to WhatsUp Gold')) { return }

    Import-CUCMWUGModule
    if (-not (Connect-WUGDiscoveryServer -WUGServer $WUGServer -WUGCredential $WUGCredential -ErrorAction Stop)) {
        throw 'Could not connect to WhatsUp Gold.'
    }

    $devices = @{}
    $plans = @{}
    foreach ($deviceEntry in $DevicePlan.Values) {
        $address = [string]$deviceEntry.IP
        $match = Find-WUGDiscoveryDeviceMatch -Name $address -Address $address
        if ($match.LookupFailed) { throw "WUG lookup failed for '$address': $($match.Error)" }
        if (-not $match.Found -and $address -notmatch '^\d{1,3}(\.\d{1,3}){3}$') {
            throw "'$address' is not in WUG and is not an IPv4 address; add it to WUG first."
        }
        if ($match.Found -and -not $match.Device.id) { throw "WUG returned no device ID for '$address'." }
        $devices[$address] = $match.Device
        $deviceName = if ($match.Found -and $match.Device.displayName) { $match.Device.displayName } else { $deviceEntry.Name }
        $plans[$address] = @(New-CUCMDiscoveryPlanFromPhoneInventory -DeviceId 0 -DeviceName $deviceName -TargetAddress $address -PhoneRows @($deviceEntry.PhoneRows))
        if (-not $plans[$address].Count) { throw "No CUCM monitor plan was generated for '$address'." }
    }

    $credentials = @{}
    foreach ($address in $plans.Keys) {
        $credential = Ensure-CUCMSnmpCredential -TargetAddress $address -SnmpSettings $SnmpSettings
        $id = Get-CUCMCredentialIdentifier -CredentialObject $credential
        if (-not $id) { throw "No WUG SNMP credential ID was returned for '$address'." }
        $credentials[$address] = @{ Id = $id; Name = (Get-CUCMSnmpCredentialName -TargetAddress $address -SnmpSettings $SnmpSettings) }
    }

    $libraryPlan = @($plans.Values | ForEach-Object { $_ })
    $library = Invoke-WUGDiscoverySync -Plan $libraryPlan -LibraryOnly -Confirm:$false -ErrorAction Stop
    if (-not $library -or $library.Failed) { throw 'CUCM monitor library synchronization failed; no devices were created or updated.' }
    $activeMap = Get-WUGMonitorLibraryMap -Type active
    foreach ($item in $libraryPlan) {
        if (-not $activeMap.ContainsKey($item.Name)) { throw "CUCM monitor '$($item.Name)' is missing from the WUG library." }
    }

    $boundPlan = @()
    foreach ($address in $plans.Keys) {
        $device = $devices[$address]
        $credential = $credentials[$address]
        if (-not $device) {
            $splat = @{
                displayName = $address; DeviceAddress = $address; Hostname = $address; Brand = 'Cisco'
                NoDefaultActiveMonitor = $true; ActiveMonitors = @($plans[$address] | ForEach-Object { $_.Name })
                ActiveMonitorPollingIntervalSeconds = $PollingIntervalSeconds
            }
            $splat["CredentialSnmpV$($SnmpSettings.SnmpVersion)"] = $credential.Name
            $created = Add-WUGDeviceTemplate @splat -Confirm:$false -ErrorAction Stop
            $deviceId = if ($created.idMap) { ($created.idMap | Select-Object -First 1).resultId } else { $created.resultId }
            if (-not $deviceId) { throw "WUG did not return a device ID for '$address'." }
            $device = [pscustomobject]@{ id = [int]$deviceId }
            if ($DeviceGroupId -gt 0) {
                Add-WUGDeviceGroupMember -GroupId $DeviceGroupId -DeviceId @([int]$device.id) -Confirm:$false -ErrorAction Stop | Out-Null
                $members = @(Get-WUGDeviceGroup -ConfigGroupId $DeviceGroupId -GroupDevices -GroupDevicesView id -ErrorAction Stop)
                if (-not @($members | Where-Object { [int]$_.id -eq [int]$device.id }).Count) {
                    throw "WUG device group $DeviceGroupId does not contain '$address'."
                }
            }
        }
        $assigned = @(Get-WUGDeviceCredential -DeviceId $device.id -Type snmp -ErrorAction Stop)
        if (-not @($assigned | Where-Object { $_.id -eq $credential.Id -or $_.credentialId -eq $credential.Id }).Count) {
            $confirmation = Set-WUGDeviceCredential -DeviceId $device.id -CredentialId $credential.Id -Assign -Confirm:$false -ErrorAction Stop
            if (-not $confirmation -or -not $confirmation.success) { throw "WUG did not confirm SNMP credential assignment on '$address'." }
        }
        foreach ($item in $plans[$address]) {
            $item.DeviceId = [int]$device.id
            $boundPlan += $item
        }
    }
    $result = Invoke-WUGDiscoverySync -Plan $boundPlan -AssignmentsOnly -PollingIntervalSeconds $PollingIntervalSeconds -PerfPollingIntervalMinutes 5 -Confirm:$false -ErrorAction Stop
    if (-not $result -or $result.Failed) { throw "CUCM monitor or attribute synchronization failed: $($result.Failed) item(s)." }
    $result.ActiveCreated += $library.ActiveCreated
    $result.PerfCreated += $library.PerfCreated
    return $result
}

if (-not $OutputPath) {
    if ($NonInteractive) {
        $OutputPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output'
    }
    else {
        $OutputPath = $env:TEMP
    }
}
if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}
$OutputDir = $OutputPath

$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
try {
    . (Join-Path $scriptDir 'DiscoveryHelpers.ps1')
}
catch {
    Write-Error "Failed to load DiscoveryHelpers.ps1: $_"
    return
}
try {
    . (Join-Path $scriptDir 'DiscoveryProvider-CUCM.ps1')
}
catch {
    Write-Error "Failed to load DiscoveryProvider-CUCM.ps1: $_"
    return
}

$dynDashPath = Join-Path (Split-Path $scriptDir -Parent) 'reports\Export-DynamicDashboardHtml.ps1'
if (Test-Path $dynDashPath) { . $dynDashPath }

if ($CollectCredentialsOnly) {
    if (-not (Get-CUCMResolvedSnmpSettings)) { throw 'No CUCM SNMP credentials were supplied.' }
    return
}

# Prompt for targets interactively if none provided
if (-not $Target -and -not $NonInteractive) {
    Write-Host 'Enter CUCM IP address(es) or hostname(s) to discover.' -ForegroundColor Yellow
    Write-Host '  Separate multiple entries with commas (e.g., 10.0.0.1, 10.0.0.2)' -ForegroundColor DarkYellow
    $targetInput = Read-Host '  CUCM Target(s)'
    if ($targetInput) {
        $Target = @($targetInput -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
    if (-not $Target -or $Target.Count -eq 0) {
        Write-Warning 'No targets specified. Exiting.'
        return
    }
}

Write-Host '=== CUCM Phone Inventory Discovery ===' -ForegroundColor Cyan
Write-Host "Targets: $($Target -join ', ')" -ForegroundColor Cyan
Write-Host ''

$snmpSettings = Get-CUCMResolvedSnmpSettings -Verbose
if (-not $snmpSettings) {
    Write-Error 'No CUCM SNMP settings available. Exiting.'
    return
}

Write-Host 'Walking ccmPhoneTable via WhatsUp Gold SNMP API...' -ForegroundColor Cyan
Write-Host "  SNMP Version: $($snmpSettings.SnmpVersion)  Port: $($snmpSettings.Port)  Timeout: $($snmpSettings.TimeoutMs)ms  Retries: $($snmpSettings.Retries)" -ForegroundColor DarkGray
if ($snmpSettings.SnmpVersion -eq 3) {
    Write-Host "  SNMP v3 User: $($snmpSettings.Username)  AuthProto: $($snmpSettings.AuthProtocol)  PrivProto: $($snmpSettings.PrivacyProtocol)" -ForegroundColor DarkGray
}
else {
    Write-Host '  Community: *****' -ForegroundColor DarkGray
}

$devicePlan = [ordered]@{}
foreach ($targetAddress in $Target) {
    Write-Host "  Walking $targetAddress ..." -ForegroundColor DarkGray -NoNewline
    try {
        $phoneRows = @(Get-CUCMPhoneInventory -DeviceName $targetAddress -TargetAddress $targetAddress -Credential $snmpSettings -Verbose)
    }
    catch {
        Write-Host ' FAILED' -ForegroundColor Red
        Write-Warning "SNMP walk error for ${targetAddress}: $_"
        $phoneRows = @()
    }
    Write-Host " $($phoneRows.Count) row(s)" -ForegroundColor $(if ($phoneRows.Count -gt 0) { 'Green' } else { 'Yellow' })
    if ($phoneRows.Count -eq 0) {
        continue
    }

    $summary = Get-CUCMPhoneStatusCounts -PhoneRows $phoneRows
    $devicePlan[$targetAddress] = [ordered]@{
        Name = $targetAddress
        IP = $targetAddress
        PhoneRows = $phoneRows
        Summary = $summary
    }
}

if ($devicePlan.Count -eq 0) {
    Write-Host ''
    Write-Host '!!! DIAGNOSTIC INFO !!!' -ForegroundColor Yellow
    Write-Host "Targets: $($Target -join ', ')" -ForegroundColor Yellow
    Write-Host "SNMP Version: $($snmpSettings.SnmpVersion)" -ForegroundColor Yellow
    Write-Host "SNMP Port: $($snmpSettings.Port)" -ForegroundColor Yellow
    Write-Host "SNMP Timeout: $($snmpSettings.TimeoutMs)ms" -ForegroundColor Yellow
    if ($snmpSettings.SnmpVersion -eq 3) {
        Write-Host "SNMP v3 Username: $($snmpSettings.Username)" -ForegroundColor Yellow
        Write-Host "SNMP v3 Context: $($snmpSettings.Context)" -ForegroundColor Yellow
        Write-Host "SNMP v3 AuthProtocol: $($snmpSettings.AuthProtocol)  PrivacyProtocol: $($snmpSettings.PrivacyProtocol)" -ForegroundColor Yellow
    }
    else {
        Write-Host "SNMP v$($snmpSettings.SnmpVersion) Community: *****" -ForegroundColor Yellow
    }
    Write-Host "Re-run with -Verbose flag for detailed SNMP walk diagnostics." -ForegroundColor Yellow
    Write-Host ''
    Write-Warning 'No CUCM phone rows were discovered.'
    if ($Action -in @('PushToWUG', 'DashboardAndPush')) { throw 'No CUCM inventory was discovered; no WUG push was started.' }
    return
}

Write-Host ''
Write-Host 'Discovery complete!' -ForegroundColor Green
foreach ($device in $devicePlan.Values) {
    Write-Host "  $($device.Name) ($($device.IP))  Phones=$($device.Summary.total)  Registered=$($device.Summary.registered)  Unregistered=$($device.Summary.unregistered)" -ForegroundColor White
}

if ($PlanOutputPath) {
    $runnerPlan = @(
        foreach ($device in $devicePlan.Values) {
            foreach ($item in @(New-CUCMDiscoveryPlanFromPhoneInventory -DeviceId 0 -DeviceName $device.Name -TargetAddress $device.IP -PhoneRows @($device.PhoneRows))) {
                $item | Add-Member -NotePropertyName DeviceName -NotePropertyValue $device.Name
                $item | Add-Member -NotePropertyName DeviceIP -NotePropertyValue $device.IP
                $item | Add-Member -NotePropertyName ProviderName -NotePropertyValue 'CUCM'
                $item
            }
        }
    )
    Export-Clixml -InputObject $runnerPlan -LiteralPath $PlanOutputPath -Depth 10 -Encoding UTF8
}

$choice = $null
if ($Action) {
    switch ($Action) {
        'PushToWUG' { $choice = '1' }
        'ExportJSON' { $choice = '2' }
        'ExportCSV' { $choice = '3' }
        'ShowTable' { $choice = '4' }
        'Dashboard' { $choice = '5' }
        'None' { $choice = '6' }
        'DashboardAndPush' { $choice = '7' }
    }
}

if (-not $choice -and $NonInteractive) {
    $choice = '5'
}

if (-not $choice) {
    Write-Host ''
    Write-Host 'What would you like to do?' -ForegroundColor Cyan
    Write-Host '  [1] Push CUCM monitor plan to WhatsUp Gold'
    Write-Host '  [2] Export inventory to JSON file'
    Write-Host '  [3] Export inventory to CSV file'
    Write-Host '  [4] Show phone table in console'
    Write-Host '  [5] Generate HTML dashboards'
    Write-Host '  [6] Exit (do nothing)'
    Write-Host '  [7] Dashboard + Push to WUG'
    Write-Host ''
    $choice = Read-Host -Prompt 'Choice [1-7]'
}

if ($choice -eq '7') {
    $actionsToRun = @('5', '1')
}
else {
    $actionsToRun = @($choice)
}

foreach ($currentChoice in $actionsToRun) {
    switch ($currentChoice) {
        '1' {
            $syncResult = Push-CUCMPlanToWUG -DevicePlan $devicePlan -SnmpSettings $snmpSettings
            if ($syncResult) {
                Write-Host ''
                Write-Host 'WUG sync complete!' -ForegroundColor Green
                Write-Host "  Active monitors created:      $($syncResult.ActiveCreated)" -ForegroundColor White
                Write-Host "  Performance monitors created: $($syncResult.PerfCreated)" -ForegroundColor White
                Write-Host "  Assigned to devices:          $($syncResult.Assigned)" -ForegroundColor White
                Write-Host "  Skipped:                      $($syncResult.Skipped)" -ForegroundColor White
                Write-Host "  Attributes updated:           $($syncResult.AttrsUpdated)" -ForegroundColor White
                if ($syncResult.Failed -gt 0) {
                    Write-Host "  Failed:                       $($syncResult.Failed)" -ForegroundColor Red
                }
            }
        }
        '2' {
            $jsonPath = Join-Path $OutputDir "CUCM-Inventory-$(Get-Date -Format yyyyMMdd-HHmmss).json"
            Export-CUCMInventoryJson -Path $jsonPath -DevicePlan $devicePlan
            Write-Host "JSON exported: $jsonPath" -ForegroundColor Green
        }
        '3' {
            $csvPath = Join-Path $OutputDir "CUCM-Inventory-$(Get-Date -Format yyyyMMdd-HHmmss).csv"
            $allRows = @()
            foreach ($device in $devicePlan.Values) {
                $allRows += @(Get-CUCMDashboardRows -PhoneRows @($device.PhoneRows))
            }
            $allRows | Export-Csv -Path $csvPath -NoTypeInformation
            Write-Host "CSV exported: $csvPath" -ForegroundColor Green
        }
        '4' {
            foreach ($device in $devicePlan.Values) {
                Get-CUCMDashboardRows -PhoneRows @($device.PhoneRows) |
                    Select-Object CallManager, PhoneName, Description, Status, Protocol, IPAddress, LastRegistered |
                    Format-Table -AutoSize
            }
        }
        '5' {
            Write-Host ''
            Write-Host 'Generating dashboards...' -ForegroundColor Cyan

            # Aggregate all phone rows
            $allRows = @()
            foreach ($device in $devicePlan.Values) {
                $allRows += @(Get-CUCMDashboardRows -PhoneRows @($device.PhoneRows))
            }

            if ($allRows.Count -eq 0) {
                Write-Warning 'No phone inventory to export.'
                break
            }

            # Create summary JSON file in output directory
            $summaryJsonPath = Join-Path $OutputDir 'CUCM-phone-inventory-summary.json'
            $allRows | ConvertTo-Json -Depth 20 | Out-File -LiteralPath $summaryJsonPath -Encoding UTF8
            Write-Host "  Summary JSON: $summaryJsonPath ($($allRows.Count) phones)" -ForegroundColor DarkGray

            # Call dashboard exporter
            $exporterPath = Join-Path $PSScriptRoot '..\cisco-cucm\Export-CUCM-Dashboard.ps1'
            if (-not (Test-Path -LiteralPath $exporterPath)) {
                Write-Warning "Dashboard exporter not found: $exporterPath"
            }
            else {
                & $exporterPath -SummaryDirectory $OutputDir -OutputDirectory $OutputDir
            }

            $dashboardFiles = @(Get-ChildItem $OutputDir -Filter 'cucm-dashboard-*.html' -ErrorAction SilentlyContinue)
            Write-Host "Generated $($dashboardFiles.Count) dashboard(s)" -ForegroundColor Green

            # Copy to WUG NmConsole if available
            $nmConsolePaths = @(
                "${env:ProgramFiles(x86)}\Ipswitch\WhatsUp\Html\NmConsole"
                "${env:ProgramFiles}\Ipswitch\WhatsUp\Html\NmConsole"
            )
            $nmConsolePath = if (-not $SkipDashboardDeployment) { $nmConsolePaths | Where-Object { Test-Path $_ } | Select-Object -First 1 }
            if ($nmConsolePath) {
                $wugDashDir = Join-Path $nmConsolePath 'dashboards'
                if (-not (Test-Path $wugDashDir)) {
                    New-Item -ItemType Directory -Path $wugDashDir -Force | Out-Null
                }

                foreach ($dashFile in $dashboardFiles) {
                    $destPath = Join-Path $wugDashDir $dashFile.Name
                    try {
                        Copy-Item -LiteralPath $dashFile.FullName -Destination $destPath -Force
                        Write-Host "  Copied to WUG: $destPath" -ForegroundColor Green
                    }
                    catch {
                        Write-Warning "Could not copy dashboard to NmConsole: $_"
                    }
                }
                Deploy-DashboardWebConfig -Path $wugDashDir
            }
        }
        default {
            Write-Host 'Discovery completed with no output action selected.' -ForegroundColor Yellow
        }
    }
}

# ---- END OF SCRIPT (do not remove this line or the closing braces above)
# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCD6aPoawJkzITkV
# 0p8YigDo05O6P/zDC2efSl8ejXihKKCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDC
# Re+E3RinqtBWXpSExGAyQ/gt3yuUBHflJzqW82FfqjANBgkqhkiG9w0BAQEFAASC
# AgBVX4a98nrLuQXZjjXfpe0JHN+s6MqyD9NU3ZOSfZsE1xQppeN4gqCp1AJqyiDk
# v2gXX4bhr9xPbG6aKe7TDDJ5MAl5R1ROILLbr7VSh+uYtMt1pAA7mY4bKkogCA+L
# E2VCj2Yju8CYIPi6hKG5j++zEUIjJAPUdsleTUtz/OCOFe/IspB9YNg0hObtzTy1
# bmgUDQ11j2qLpHSdVc0xOY1t/rj2xj0MbnGNnzdZ0IllhLiF2PdXtKhRdwcY6rbJ
# Ym4srGEyzFAhpJ5HZ8KWokZj4MTLu6k4M/LwxG7t2ur+K5NOGR+sXiQBU6MqujC1
# 3EwcZx+P9AtDJG72kBjdpxuCTv/ViDwdAVll6hN/w6gaYgmVrSgp3hAywKACfVMJ
# gDoL4pI40HJzo1BkXeLZd4jQ0Os6t8+Cswbz/GYQSgPVOWIVFFWXYJ+0Xo9IlPhW
# vbYrHYpTV2nGsocrEGVAC/S5LoO3t2gp1dtMS3SHCpH4XyhXMbTrrVOYZ5ez9x9v
# 9LDyeb2Cx6sls65vJaL/SvguXXFne/1Enu68u/Dn5sU7hgGq8TGgjZZLNMwsZ2uK
# /7jzGWcnHSTlg7uQ1TOkxgll8s/YVq2QZNo/pPKxV4ICwtgtFfIbN+feypYRG9+Y
# kjErX4AFVNzPRIsC4WlLWLa+qo8zg+xMbFxn0YjadfA4y6GCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDExMjQ2NDZaMC8GCSqGSIb3DQEJBDEiBCAeDcjhOw/E
# HjButJwrrvalWnsuL/rkh0q/37F7sNLDMTANBgkqhkiG9w0BAQEFAASCAgCdyZOn
# v33dpVnl/rey7cO7dLoUO6LiRfpLCYONQqkhrDw4/5TWcIhm52QjoZRk+B55yUq8
# LWA1XKoSOe6hGXd0KyNJZCDyPd2zEOHRZDFJYrrbuKsQSZIdCRVZkAT4YJUNGZh1
# ZhHD1edqUTimgC4fn92WpqpU+XmLQpXLNo91FYK+j7BKcwYhCTM26e9Lanw4H2fl
# vL91yPCzILlDX9X2G/uoj0gm1Hq9VeZLN2o8Iqc1CFLAaSZMf36F4oFJR1AatlKR
# sBz8qGc72FC54ThNgkqayUnvX8+MJ27WbJYUjlVhK44uQ4q8My+XothUBKShziPb
# g0VwhwZZ3HOZUFLV4UbQFhxcYteIbazu1sG3Uk3S8UZj07Y/T/iNpUf0loCWNGwN
# ddl/z187+Ac4fPMR0jlkTGKQS5ta9f6X65gFkcDrPz7Zk05HT3qg8fyewkn/2YTF
# TdHP99etk+HCIy3+XF0BFwaltXA00aGWYJxLtFboS6hPvq0XugXepsUnHE+63SpR
# qdIrw2QBYn1ZA3ixgiQPFIjWK/E1D4WSZ5fKWbO/Ge39XSK9aajun5jNHpmheDrq
# AJLAb8VrtR1nfrsVQ0H3w6jkD1Ap5WvJeu0vAD6cXdqPrNcSIXdCXFNgDo9jP19T
# HVYiQjkBuN/kXsSgE5SWVjJvyWIpPbJ7fcgqCA==
# SIG # End signature block
