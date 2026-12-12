#requires -Version 5.1

<#
.SYNOPSIS
    Discover Cisco WLC wireless infrastructure via SNMP and optionally push monitors to WUG.

.DESCRIPTION
    Standalone wrapper for CiscoWLC discovery provider. Uses WhatsUpGoldPS.Snmp module
    to query Cisco LWAPP MIBs and generate comprehensive wireless network inventory:

      - Access Points (health, uptime, model, location)
      - Wireless Clients (SSID, AP mapping, authentication, device type)
      - WLANs (SSIDs, security profiles, radio policy)
      - System information and statistics

    Actions:
      PushToWUG         Create or reuse WUG devices and sync monitors.
      ExportJSON        Export discovery data as JSON files.
      ExportCSV         Export discovery data as CSV files.
      ShowTable         Display results in console table format.
      Dashboard         Generate interactive HTML dashboards.
      DashboardAndPush  Generate dashboards and push to WUG.
      None              Run discovery but skip export/push (useful for testing).

.PARAMETER Target
    Array of WLC IP addresses or hostnames to discover.

.PARAMETER Action
    Action to perform after discovery. Valid values:
    'PushToWUG', 'ExportJSON', 'ExportCSV', 'ShowTable', 'Dashboard', 'DashboardAndPush', 'ExportToWUG', 'None'
    ExportToWUG: Export previously discovered data to WUG without running discovery again.

.PARAMETER SnmpVersion
    SNMP version to use. Valid values: 1, 2, 3. Default: 2

.PARAMETER Community
    SNMPv1/v2c community string. Default: 'public'

.PARAMETER SnmpUsername
    SNMP v3 username (security name).

.PARAMETER SnmpContext
    SNMP v3 context.

.PARAMETER SnmpAuthProtocol
    SNMP v3 authentication protocol. Valid values: 'None', 'MD5', 'SHA', 'SHA1', 'SHA256', 'SHA384', 'SHA512'.

.PARAMETER SnmpAuthPassword
    SNMP v3 authentication password.

.PARAMETER SnmpPrivacyProtocol
    SNMP v3 privacy protocol. Valid values: 'None', 'DES', '3DES', 'TripleDES', 'AES', 'AES128', 'AES192', 'AES256'.

.PARAMETER SnmpPrivacyPassword
    SNMP v3 privacy password.

.PARAMETER SnmpPort
    SNMP port. Default: 161.

.PARAMETER TimeoutMs
    SNMP query timeout in milliseconds. Default: 10000 (10 seconds).

.PARAMETER Retries
    SNMP retry count. Default: 1.

.PARAMETER VaultName
    Optional DPAPI vault bundle name for SNMP settings. Default: CiscoWLC.Snmp.

.PARAMETER WUGServer
    WhatsUp Gold server IP or hostname. Default: 192.168.74.74.

.PARAMETER WUGCredential
    PSCredential for WhatsUp Gold authentication.

.PARAMETER DeviceGroupId
    Device group ID in WhatsUp Gold for discovered devices. Default: 0 (root group).

.PARAMETER SNMPCredentialName
    Existing WUG SNMP credential to assign to AP devices. If omitted, devices
    must inherit or already have an appropriate credential.

.PARAMETER PollingIntervalSeconds
    Polling interval in seconds for created monitors. Valid range: 60-86400. Default: 300.

.PARAMETER OutputPath
    Directory for exported discovery plans. Default: %LOCALAPPDATA%\WhatsUpGoldPS\DiscoveryHelpers\Output (for non-interactive or WUG push), or %TEMP% for interactive mode.

.PARAMETER SkipDashboardDeployment
    Do not copy the generated dashboard to a local WUG installation.

.PARAMETER PlanOutputPath
    Optional CLIXML monitor plan for one controller, used by the discovery runner.

.PARAMETER CollectCredentialsOnly
    Resolve and save missing SNMP credentials without running discovery.

.PARAMETER NonInteractive
    Suppress prompts. Requires direct SNMP parameters or a saved vault bundle.

.EXAMPLE
    # Standalone discovery with SNMPv2c
    .\Setup-CiscoWLC-Discovery.ps1 -Target '192.168.75.33' -SnmpVersion 2 -Community 'public' -Action Dashboard

.EXAMPLE
    # Discover with SNMPv3
    .\Setup-CiscoWLC-Discovery.ps1 `
        -Target '10.0.0.100' `
        -SnmpVersion 3 `
        -SnmpUsername 'snmpuser' `
        -SnmpAuthProtocol 'SHA' `
        -SnmpAuthPassword 'authpass123' `
        -SnmpPrivacyProtocol 'AES128' `
        -SnmpPrivacyPassword 'privpass123' `
        -Action Dashboard

.EXAMPLE
    # Non-interactive with WUG push
    .\Setup-CiscoWLC-Discovery.ps1 -Target '192.168.75.33' -SnmpVersion 2 -Community 'public' -Action PushToWUG -NonInteractive

.EXAMPLE
    # Export previously discovered data to WUG (no discovery)
    .\Setup-CiscoWLC-Discovery.ps1 -Target '192.168.75.33' -Action ExportToWUG -WUGServer 192.168.74.74

.NOTES
    Author: Jason Alberino
    Requires: WhatsUpGoldPS.Snmp module, DiscoveryHelpers.ps1, DiscoveryProvider-CiscoWLC.ps1
    Optional: WhatsUpGoldPS module (for WUG integration), Export-DynamicDashboardHtml (for dashboards)
    Encoding: UTF-8 with BOM
#>

[CmdletBinding(SupportsShouldProcess)]
param(
    [string[]]$Target,

    [ValidateSet('PushToWUG', 'ExportJSON', 'ExportCSV', 'ShowTable', 'Dashboard', 'DashboardAndPush', 'ExportToWUG', 'None')]
    [string]$Action,

    [ValidateSet(1, 2, 3)]
    [int]$SnmpVersion = 2,

    [string]$Community = 'public',

    [string]$SnmpUsername,

    [string]$SnmpContext,

    [ValidateSet('None', 'MD5', 'SHA', 'SHA1', 'SHA256', 'SHA384', 'SHA512')]
    [string]$SnmpAuthProtocol = 'SHA',

    [string]$SnmpAuthPassword,

    [ValidateSet('None', 'DES', '3DES', 'TripleDES', 'AES', 'AES128', 'AES192', 'AES256')]
    [string]$SnmpPrivacyProtocol = 'AES128',

    [string]$SnmpPrivacyPassword,

    [int]$SnmpPort = 161,

    [int]$TimeoutMs = 10000,

    [int]$Retries = 1,

    [Alias('SnmpProfile')]
    [string]$VaultName = 'CiscoWLC.Snmp',

    [string]$WUGServer = '192.168.74.74',

    [PSCredential]$WUGCredential,

    [int]$DeviceGroupId = 0,

    [string]$SNMPCredentialName,

    [ValidateRange(60, 86400)]
    [int]$PollingIntervalSeconds = 300,

    [string]$OutputPath,

    [string]$PlanOutputPath,

    [switch]$CollectCredentialsOnly,

    [switch]$SkipDashboardDeployment,

    [switch]$NonInteractive
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$script:InputSnmpVersionSpecified         = $PSBoundParameters.ContainsKey('SnmpVersion')
$script:InputCommunitySpecified           = $PSBoundParameters.ContainsKey('Community')
$script:InputSnmpAuthProtocolSpecified    = $PSBoundParameters.ContainsKey('SnmpAuthProtocol')
$script:InputSnmpPrivacyProtocolSpecified = $PSBoundParameters.ContainsKey('SnmpPrivacyProtocol')

$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
. (Join-Path $scriptDir 'DiscoveryHelpers.ps1')
. (Join-Path $scriptDir 'DiscoveryProvider-CiscoWLC.ps1')

# ============================================================================
# Helper: SecureString <-> plaintext (vault field I/O)
# ============================================================================
function ConvertTo-WLCPlainText {
    param($Value)
    if ($null -eq $Value) { return '' }
    if ($Value -is [System.Security.SecureString]) {
        $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Value)
        try { return [System.Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) }
        finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    return [string]$Value
}

function ConvertTo-WLCSecureString {
    param([string]$Value)
    if ([string]::IsNullOrEmpty($Value)) {
        $ss = New-Object System.Security.SecureString
        $ss.MakeReadOnly()
        return $ss
    }
    return (ConvertTo-SecureString -String $Value -AsPlainText -Force)
}

# ============================================================================
# Vault credential resolver for SNMP settings
# ============================================================================
function Get-WLCResolvedSnmpSettings {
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
        $savedLabel   = if ($savedVersion -eq '3') { 'SNMP v3' } else { "SNMP v$savedVersion" }

        if ($script:InputSnmpVersionSpecified -and [int]$savedVersion -ne [int]$SnmpVersion) {
            throw "Vault credential '$VaultName' contains $savedLabel settings, not SNMP v$SnmpVersion. Select a different vault name; the existing credential was not changed."
        }
        elseif ($NonInteractive -or $Action) {
            Write-Host "  Vault: $VaultName" -ForegroundColor DarkGray
            Write-Host "  Found: $savedLabel settings" -ForegroundColor Green
            Write-Host '  Using existing credential.' -ForegroundColor Green
        }
        else {
            Write-Host "  Vault: $VaultName" -ForegroundColor DarkGray
            Write-Host "  Found: $savedLabel settings" -ForegroundColor Green

            $choice = Read-Host -Prompt '  Use existing? [Y]es / [R]eset / [N]o skip'
            switch -Regex ($choice) {
                '^[Rr]' {
                    Write-Host '  Removing old credential...' -ForegroundColor Yellow
                    Remove-DiscoveryCredential -Name $VaultName -Confirm:$false -ErrorAction SilentlyContinue
                    $saved = $null
                }
                '^[Nn]' {
                    Write-Host '  Skipped.' -ForegroundColor DarkGray
                    return $null
                }
                default { Write-Host '  Using existing credential.' -ForegroundColor Green }
            }
        }
    }

    # ---- Resolve each setting (explicit param wins over vault) ----
    $resolvedVersion = $SnmpVersion
    if ($saved -and $saved.ContainsKey('SnmpVersion') -and -not $script:InputSnmpVersionSpecified) {
        $resolvedVersion = [int]$saved['SnmpVersion']
    }

    $resolvedCommunity = $Community
    if ((-not $script:InputCommunitySpecified -or [string]::IsNullOrWhiteSpace($resolvedCommunity)) -and $saved -and $saved.ContainsKey('Community')) {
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

    $resolvedAuthPassword = ConvertTo-WLCPlainText $SnmpAuthPassword
    if ([string]::IsNullOrWhiteSpace($resolvedAuthPassword) -and $saved -and $saved.ContainsKey('AuthPassword')) {
        $resolvedAuthPassword = [string]$saved['AuthPassword']
    }

    $resolvedPrivacyPassword = ConvertTo-WLCPlainText $SnmpPrivacyPassword
    if ([string]::IsNullOrWhiteSpace($resolvedPrivacyPassword) -and $saved -and $saved.ContainsKey('PrivacyPassword')) {
        $resolvedPrivacyPassword = [string]$saved['PrivacyPassword']
    }

    # ---- Prompt for any missing required values ----
    if ($resolvedVersion -in @(1, 2) -and [string]::IsNullOrWhiteSpace($resolvedCommunity)) {
        if ($NonInteractive) {
            throw 'SNMP community is required for non-interactive SNMP v1/v2 discovery.'
        }
        $resolvedCommunity = ConvertTo-WLCPlainText (Read-Host -AsSecureString -Prompt 'SNMP read community')
        if ([string]::IsNullOrWhiteSpace($resolvedCommunity)) { throw 'SNMP community is required.' }
    }

    if ($resolvedVersion -eq 3) {
        if ([string]::IsNullOrWhiteSpace($resolvedUsername)) {
            if ($NonInteractive) { throw 'SNMP v3 username is required for non-interactive discovery.' }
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

        if (-not [string]::IsNullOrWhiteSpace($resolvedAuthProtocol) -and
            $resolvedAuthProtocol -ne 'None' -and
            [string]::IsNullOrWhiteSpace($resolvedAuthPassword)) {
            if ($NonInteractive) { throw 'SNMP v3 auth password is required when SnmpAuthProtocol is set.' }
            $resolvedAuthPassword = ConvertTo-WLCPlainText (Read-Host -AsSecureString -Prompt 'SNMP v3 auth password')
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

        if (-not [string]::IsNullOrWhiteSpace($resolvedPrivacyProtocol) -and
            $resolvedPrivacyProtocol -ne 'None' -and
            [string]::IsNullOrWhiteSpace($resolvedPrivacyPassword)) {
            if ($NonInteractive) { throw 'SNMP v3 privacy password is required when SnmpPrivacyProtocol is set.' }
            $resolvedPrivacyPassword = ConvertTo-WLCPlainText (Read-Host -AsSecureString -Prompt 'SNMP v3 privacy password')
            if ([string]::IsNullOrWhiteSpace($resolvedPrivacyPassword)) { throw 'SNMP v3 privacy password is required.' }
        }
        if ($resolvedAuthProtocol -eq 'None' -and $resolvedPrivacyProtocol -ne 'None') {
            throw 'SNMPv3 privacy requires authentication.'
        }
    }
    else {
        # v1/v2 -- clear v3-only fields
        $resolvedUsername        = ''
        $resolvedContext         = ''
        $resolvedAuthProtocol    = 'None'
        $resolvedAuthPassword    = ''
        $resolvedPrivacyProtocol = 'None'
        $resolvedPrivacyPassword = ''
    }

    $settings = [ordered]@{
        SnmpVersion      = $resolvedVersion
        Community        = $resolvedCommunity
        Username         = $resolvedUsername
        Context          = $resolvedContext
        AuthProtocol     = $resolvedAuthProtocol
        AuthPassword     = $resolvedAuthPassword
        PrivacyProtocol  = $resolvedPrivacyProtocol
        PrivacyPassword  = $resolvedPrivacyPassword
        Port             = $SnmpPort
        TimeoutMs        = $TimeoutMs
        Retries          = $Retries
    }

    # ---- Persist to vault (interactive mode only) ----
    if (-not $NonInteractive -and $VaultName -and -not $saved) {
        $fields = [ordered]@{
            SnmpVersion = ConvertTo-WLCSecureString -Value ([string]$settings.SnmpVersion)
        }
        if ([int]$settings.SnmpVersion -in @(1, 2)) {
            if (-not [string]::IsNullOrWhiteSpace($settings.Community)) {
                $fields['Community'] = ConvertTo-WLCSecureString -Value $settings.Community
            }
        }
        else {
            if (-not [string]::IsNullOrWhiteSpace($settings.Username)) {
                $fields['Username'] = ConvertTo-WLCSecureString -Value $settings.Username
            }
            if (-not [string]::IsNullOrWhiteSpace($settings.Context)) {
                $fields['Context'] = ConvertTo-WLCSecureString -Value $settings.Context
            }
            $fields['AuthProtocol']    = ConvertTo-WLCSecureString -Value ([string]$settings.AuthProtocol)
            $fields['PrivacyProtocol'] = ConvertTo-WLCSecureString -Value ([string]$settings.PrivacyProtocol)
            if (-not [string]::IsNullOrWhiteSpace($settings.AuthPassword)) {
                $fields['AuthPassword'] = ConvertTo-WLCSecureString -Value $settings.AuthPassword
            }
            if (-not [string]::IsNullOrWhiteSpace($settings.PrivacyPassword)) {
                $fields['PrivacyPassword'] = ConvertTo-WLCSecureString -Value $settings.PrivacyPassword
            }
        }
        Save-DiscoveryCredential -Name $VaultName -Fields $fields -Description 'CiscoWLC SNMP settings' -Force | Out-Null
    }

    return $settings
}

if ($CollectCredentialsOnly) {
    if (-not (Get-WLCResolvedSnmpSettings)) { throw 'No Cisco WLC SNMP credentials were supplied.' }
    return
}


if (-not $OutputPath) {
    if ($NonInteractive -or $Action -in @('PushToWUG', 'DashboardAndPush', 'ExportToWUG')) {
        $OutputPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output'
    }
    else {
        $OutputPath = $env:TEMP
    }
}
if (-not (Test-Path -LiteralPath $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

# ============================================================================
#  region Load Dependencies
# ============================================================================

# NonInteractive fallback: default to Dashboard if no Action specified
if ($NonInteractive -and -not $Action) { $Action = 'Dashboard' }

# Load dashboard generator for Dashboard/DashboardAndPush actions
$generateDashboard = $Action -in @('Dashboard', 'DashboardAndPush')
if ($generateDashboard) {
    $dynDashPath = Join-Path (Split-Path $scriptDir -Parent) 'reports\Export-DynamicDashboardHtml.ps1'
    if (Test-Path $dynDashPath) {
        . $dynDashPath
    } else {
        Write-Warning "Dashboard generator not found at $dynDashPath"
        $generateDashboard = $false
    }
}

Write-Host "`n=== Cisco WLC Discovery ===" -ForegroundColor Cyan
Write-Host "Output Directory: $OutputPath`n" -ForegroundColor Yellow

# Create output subdirectories (needed for all modes)
$fullDir = Join-Path $OutputPath 'full'
$summaryDir = Join-Path $OutputPath 'summary'
$dashboardDir = Join-Path $summaryDir 'dashboards'

foreach ($dir in @($fullDir, $summaryDir, $dashboardDir)) {
    if (-not (Test-Path -LiteralPath $dir)) {
        New-Item -ItemType Directory -Path $dir -Force | Out-Null
    }
}

# ============================================================================
#  region Discovery: Direct SNMP Walks
# ============================================================================

# Prompt for targets interactively if none provided
if (-not $Target -and -not $NonInteractive) {
    Write-Host 'Enter WLC IP address(es) or hostname(s) to discover.' -ForegroundColor Yellow
    Write-Host '  Separate multiple entries with commas (e.g., 10.0.0.1, 10.0.0.2)' -ForegroundColor DarkYellow
    $targetInput = Read-Host '  WLC Target(s)'
    if ($targetInput) {
        $Target = @($targetInput -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    }
    if (-not $Target -or $Target.Count -eq 0) {
        Write-Warning 'No targets specified. Exiting.'
        return
    }
}

if (-not $Target -and $NonInteractive) { throw 'Cisco WLC discovery requires at least one target.' }

if ($Target -and $Target.Count -gt 1) {
    if ($PlanOutputPath) { throw 'Cisco WLC monitor plan export requires exactly one controller per run.' }
    foreach ($controller in $Target) {
        $childParams = @{}
        foreach ($name in $PSBoundParameters.Keys) { $childParams[$name] = $PSBoundParameters[$name] }
        $childParams.Target = @($controller)
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            $hash = [BitConverter]::ToString($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($controller.ToLowerInvariant()))).Replace('-', '')
        }
        finally { $sha.Dispose() }
        $childParams.OutputPath = Join-Path $OutputPath "controller-$hash"
        & $MyInvocation.MyCommand.Path @childParams
    }
    return
}

if ($Target -and $Action -ne 'ExportToWUG') {
    if ($PlanOutputPath -and $Target.Count -ne 1) { throw 'Cisco WLC monitor plan export requires exactly one controller per run.' }
    $inventoryProvenance = Join-Path $summaryDir 'wireless-ap-inventory-provenance.json'
    if (Test-Path -LiteralPath $inventoryProvenance) {
        Remove-Item -LiteralPath $inventoryProvenance -Force -ErrorAction Stop
    }
    Write-Host "Mode: Direct SNMP bulk walks" -ForegroundColor Green
    Write-Host "Target: $($Target -join ', ')" -ForegroundColor Yellow

    # ---- Resolve SNMP credentials (vault or direct params) ----
    Write-Host "`nStep 0: Resolving SNMP credentials (vault: $VaultName)..." -ForegroundColor Cyan
    $snmpSettings = Get-WLCResolvedSnmpSettings
    if (-not $snmpSettings) {
        Write-Warning 'No SNMP credentials available. Exiting.'
        return
    }

    # Map numeric SnmpVersion (1, 2, 3) to version strings used by SNMP module (V1, V2, V3)
    $snmpVersionStr = @{ 1 = 'V1'; 2 = 'V2'; 3 = 'V3' }[[int]$snmpSettings.SnmpVersion]
    Write-Host "SNMP Version: $snmpVersionStr`n" -ForegroundColor Yellow

    # Load SNMP module
    Write-Host "Step 1: Loading SNMP module..." -ForegroundColor Cyan
    $snmpModulePath = Join-Path (Split-Path $scriptDir -Parent) 'snmp\WhatsUpGoldPS.Snmp\WhatsUpGoldPS.Snmp.psd1'
    Import-Module $snmpModulePath -Force -ErrorAction Stop
    Import-SharpSnmpLib -ErrorAction Stop | Out-Null
    Write-Host "  [+] SNMP module loaded`n" -ForegroundColor Green

    # Define OID trees for discovery
    $oidTrees = @(
        @{ Name = 'wireless-sys'; OID = '1.3.6.1.4.1.9.9.618'; File = 'wireless-sys.jsonl'; Required = $false },
        @{ Name = 'wireless-ap'; OID = '1.3.6.1.4.1.9.9.513.1.1.1'; File = 'wireless-ap.jsonl'; Required = $true },
        @{ Name = 'wireless-dot11-client'; OID = '1.3.6.1.4.1.9.9.599.1.3.1'; File = 'wireless-dot11-client.jsonl'; Required = $true },
        @{ Name = 'wireless-wlan'; OID = '1.3.6.1.4.1.9.9.512.1.1.1'; File = 'wireless-wlan.jsonl'; Required = $true },
        @{ Name = 'wireless-dot11'; OID = '1.3.6.1.4.1.9.9.612'; File = 'wireless-dot11.jsonl'; Required = $false },
        @{ Name = 'wireless-rogue'; OID = '1.3.6.1.4.1.9.9.610'; File = 'wireless-rogue.jsonl'; Required = $false },
        @{ Name = 'wireless-rf'; OID = '1.3.6.1.4.1.9.9.778'; File = 'wireless-rf.jsonl'; Required = $false },
        @{ Name = 'wireless-mobility-ext'; OID = '1.3.6.1.4.1.9.9.846'; File = 'wireless-mobility-ext.jsonl'; Required = $false },
        @{ Name = 'wireless-airespace-client'; OID = '1.3.6.1.4.1.14179.2.1.4'; File = 'wireless-airespace-client.jsonl'; Required = $false },
        @{ Name = 'wireless-airespace-ap'; OID = '1.3.6.1.4.1.14179.2.2.1'; File = 'wireless-airespace-ap.jsonl'; Required = $false }
    )

    $timestamp = Get-Date -Format 'yyyyMMdd-HHmmss'

    foreach ($wlcAddress in $Target) {
        Write-Host "Step 2: SNMP Bulk Walk for $wlcAddress" -ForegroundColor Cyan
        
        foreach ($tree in $oidTrees) {
            Write-Host "  Walking $($tree.Name) ($($tree.OID))..." -ForegroundColor Gray
            
            try {
                $walkParams = @{
                    Target         = $wlcAddress
                    Table          = $tree.OID
                    MaxRepetitions = 25
                    Timeout        = $snmpSettings.TimeoutMs
                    ErrorAction    = 'Stop'
                }

                if ($snmpVersionStr -eq 'V3') {
                    $walkParams['Version']      = 'V3'
                    $walkParams['Username']     = $snmpSettings.Username
                    $walkParams['ContextName']  = $snmpSettings.Context
                    $walkParams['Port']         = $snmpSettings.Port
                    $walkParams['AuthProtocol'] = $snmpSettings.AuthProtocol
                    $walkParams['AuthPassword'] = $snmpSettings.AuthPassword
                    $walkParams['PrivProtocol'] = $snmpSettings.PrivacyProtocol
                    $walkParams['PrivPassword'] = $snmpSettings.PrivacyPassword
                    $walk = Invoke-SNMPBulkWalkFriendly @walkParams
                } else {
                    $walkParams['Version']   = $snmpVersionStr
                    $walkParams['Community'] = $snmpSettings.Community
                    $walk = Invoke-CiscoWLCCommunityWalk @walkParams
                }
                
                Write-Host "    [+] Retrieved $($walk.Variables.Count) variables" -ForegroundColor Green
                
                # Export to JSONL
                $jsonlPath = Join-Path $fullDir $tree.File
                $writer = [System.IO.StreamWriter]::new($jsonlPath, $false, [System.Text.Encoding]::UTF8)
                try {
                    foreach ($var in $walk.Variables) {
                        $obj = @{
                            OID = [string]$var.Id
                            Value = [string]$var.Data
                            Type = $var.Data.GetType().Name
                        }
                        if ($var.Data -is [Lextm.SharpSnmpLib.OctetString]) {
                            $hexVal = $var.Data.ToHexString()
                            if (-not [string]::IsNullOrWhiteSpace($hexVal)) {
                                $obj['HexValue'] = $hexVal
                            }
                        }
                        $json = $obj | ConvertTo-Json -Compress
                        $writer.WriteLine($json)
                    }
                }
                finally {
                    $writer.Dispose()
                }
                
                Write-Host "    [+] Exported to $($tree.File)" -ForegroundColor Green
            }
            catch {
                if ($tree.Required) {
                    Write-Host "    [-] Failed: $_" -ForegroundColor Red
                    throw
                }
                else {
                    Write-Host "    [!] Skipped (optional): $_" -ForegroundColor Yellow
                    $jsonlPath = Join-Path $fullDir $tree.File
                    '' | Out-File -FilePath $jsonlPath -Encoding UTF8
                }
            }
        }
    }

    # Step 3: Build summaries
    Write-Host "`nStep 3: Building summaries..." -ForegroundColor Cyan
    $buildScript = Join-Path (Split-Path $scriptDir -Parent) 'cisco-wlc\Build-Wireless-Summaries.ps1'
    if (Test-Path $buildScript) {
        & $buildScript -InputDirectory $fullDir -OutputDirectory $summaryDir -ErrorAction Stop
        $inventoryPath = Join-Path $summaryDir 'wireless-ap-inventory-summary.json'
        if (-not (Test-Path -LiteralPath $inventoryPath -PathType Leaf)) {
            throw "AP inventory was not generated: $inventoryPath"
        }
        $provenance = [ordered]@{
            Version = 1
            Controller = [string]$Target[0]
            InventorySha256 = (Get-FileHash -LiteralPath $inventoryPath -Algorithm SHA256 -ErrorAction Stop).Hash
        }
        $provenance | ConvertTo-Json | Set-Content -LiteralPath $inventoryProvenance -Encoding UTF8 -ErrorAction Stop
        Write-Host "  [+] Summaries built" -ForegroundColor Green
    }
    else {
        throw "Build-Wireless-Summaries.ps1 not found at $buildScript"
    }

    if ($PlanOutputPath) {
        $apExportScript = Join-Path (Split-Path $scriptDir -Parent) 'cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1'
        if (-not (Test-Path -LiteralPath $apExportScript)) { throw "AP exporter not found: $apExportScript" }
        & $apExportScript -InputDirectory $fullDir -WLCAddress $Target[0] -PollingIntervalSeconds $PollingIntervalSeconds -PlanOutputPath $PlanOutputPath -ErrorAction Stop
        if (-not (Test-Path -LiteralPath $PlanOutputPath)) { throw 'Cisco WLC AP monitor plan was not generated.' }
    }

    # Step 4: Post-discovery action
    # If no -Action was specified and not NonInteractive, show an interactive menu
    if (-not $Action -and -not $NonInteractive) {
        Write-Host ''
        Write-Host 'What would you like to do?' -ForegroundColor Cyan
        Write-Host '  [1] Generate HTML dashboards'
        Write-Host '  [2] Push AP devices to WhatsUp Gold'
        Write-Host '  [3] Dashboard + Push to WUG'
        Write-Host '  [4] Export inventory to JSON file'
        Write-Host '  [5] Exit (do nothing)'
        Write-Host ''
        $menuChoice = Read-Host -Prompt 'Choice [1-5]'
        switch ($menuChoice) {
            '1' { $Action = 'Dashboard' }
            '2' { $Action = 'PushToWUG' }
            '3' { $Action = 'DashboardAndPush' }
            '4' { $Action = 'ExportJSON' }
            '5' { $Action = 'None' }
            default { $Action = 'None' }
        }
        # Re-evaluate dashboard flag after menu selection
        $generateDashboard = $Action -in @('Dashboard', 'DashboardAndPush')
    }

    if ($generateDashboard) {
        Write-Host "`nStep 4: Generating dashboards..." -ForegroundColor Cyan
        $dashboardScript = Join-Path (Split-Path $scriptDir -Parent) 'cisco-wlc\Export-Wireless-Dashboard-Pack.ps1'
        if (Test-Path $dashboardScript) {
            # Resolve repo root: scriptDir is helpers/discovery, go up to repo root
            $repoRoot = Split-Path (Split-Path $scriptDir -Parent) -Parent
            & $dashboardScript -SummaryDirectory $summaryDir -OutputDirectory $dashboardDir -WhatsUpGoldPsRepoPath $repoRoot
            Write-Host "  [+] Dashboards generated" -ForegroundColor Green
            
            $indexPath = Join-Path $dashboardDir 'wireless-dashboard-index.html'
            if ((Test-Path $indexPath) -and -not $NonInteractive) {
                Write-Host "`nDashboard: $indexPath" -ForegroundColor Yellow
                Write-Host "Opening in browser..." -ForegroundColor Gray
                Start-Process $indexPath
            }

            # Copy dashboards to WUG NmConsole if installed locally
            $nmConsolePaths = @(
                "${env:ProgramFiles(x86)}\Ipswitch\WhatsUp\Html\NmConsole"
                "${env:ProgramFiles}\Ipswitch\WhatsUp\Html\NmConsole"
            )
            $nmConsolePath = if (-not $SkipDashboardDeployment) { $nmConsolePaths | Where-Object { Test-Path $_ } | Select-Object -First 1 }
            if ($nmConsolePath) {
                $wugDashDir = Join-Path $nmConsolePath 'dashboards'
                if (-not (Test-Path $wugDashDir)) { New-Item -ItemType Directory -Path $wugDashDir -Force | Out-Null }
                $dashboardFiles = @(Get-ChildItem $dashboardDir -Filter '*.html' -ErrorAction SilentlyContinue)
                foreach ($dashFile in $dashboardFiles) {
                    $destPath = Join-Path $wugDashDir $dashFile.Name
                    try {
                        Copy-Item -LiteralPath $dashFile.FullName -Destination $destPath -Force
                        Write-Host "  Copied to WUG: $destPath" -ForegroundColor Green
                    }
                    catch {
                        Write-Warning "Could not copy dashboard to NmConsole (run as admin?): $_"
                    }
                }
                Deploy-DashboardWebConfig -Path $wugDashDir
                Write-Host "  Access via WUG web UI: /NmConsole/dashboards/" -ForegroundColor Cyan
            }
        }
        else {
            Write-Warning "Export-Wireless-Dashboard-Pack.ps1 not found"
        }
    }

    Write-Host "`n=== Discovery Complete ===" -ForegroundColor Cyan
    Write-Host "Full data: $fullDir" -ForegroundColor Gray
    Write-Host "Summaries: $summaryDir" -ForegroundColor Gray
    if ($generateDashboard) {
        Write-Host "Dashboards: $dashboardDir" -ForegroundColor Gray
    }
}

# ============================================================================
#  region WUG Integration Mode
# ============================================================================

if ($Action -in @('PushToWUG', 'DashboardAndPush')) {
    Write-Host "`nMode: WUG Integration (Push to WhatsUp Gold)" -ForegroundColor Green
    
    # For each WLC target, create AP devices in WUG
    foreach ($wlcAddress in $Target) {
        Write-Host "`nStep 5: Creating/updating AP devices in WUG for $wlcAddress..." -ForegroundColor Cyan
        
        $apExportScript = Join-Path (Split-Path $scriptDir -Parent) 'cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1'
        if (Test-Path $apExportScript) {
            $apSplat = @{
                InputDirectory = $fullDir
                WLCAddress = $wlcAddress
                DeviceGroupId = $DeviceGroupId
                PollingIntervalSeconds = $PollingIntervalSeconds
                Verbose = $VerbosePreference -ne 'SilentlyContinue'
            }
            if ($PSBoundParameters.ContainsKey('WUGServer') -or $WUGCredential) { $apSplat['WUGServer'] = "https://$WUGServer`:9644" }
            
            if ($WUGCredential) {
                $apSplat['WUGCredential'] = $WUGCredential
            }
            if ($SNMPCredentialName) { $apSplat['SNMPCredentialName'] = $SNMPCredentialName }
            
            try {
                & $apExportScript @apSplat
                Write-Host "  [+] AP device export complete" -ForegroundColor Green
            }
            catch {
                throw "AP device export failed: $_"
            }
        }
        else {
            throw "AP device export script not found at $apExportScript"
        }
    }
}

# ============================================================================
#  region ExportToWUG Mode (Export Only, No Discovery)
# ============================================================================

if ($Action -eq 'ExportToWUG') {
    Write-Host "`nMode: Export to WhatsUp Gold (No Discovery)" -ForegroundColor Green
    
    # Verify output directory exists with summary data
    $inventoryPath = Join-Path $summaryDir 'wireless-ap-inventory-summary.json'
    if (-not (Test-Path -LiteralPath $inventoryPath -PathType Leaf)) {
        throw "AP inventory not found: $inventoryPath. Run discovery first."
    }
    
    # For each WLC target, create/update AP devices in WUG
    foreach ($wlcAddress in $Target) {
        Write-Host "`nExporting AP devices in WUG for $wlcAddress..." -ForegroundColor Cyan
        
        $apExportScript = Join-Path (Split-Path $scriptDir -Parent) 'cisco-wlc\Export-CiscoWLCAPDevicesToWUG.ps1'
        if (Test-Path $apExportScript) {
            $apSplat = @{
                InputDirectory = $fullDir
                WLCAddress = $wlcAddress
                DeviceGroupId = $DeviceGroupId
                PollingIntervalSeconds = $PollingIntervalSeconds
                Verbose = $VerbosePreference -ne 'SilentlyContinue'
            }
            if ($PSBoundParameters.ContainsKey('WUGServer') -or $WUGCredential) { $apSplat['WUGServer'] = "https://$WUGServer`:9644" }
            
            if ($WUGCredential) {
                $apSplat['WUGCredential'] = $WUGCredential
            }
            if ($SNMPCredentialName) { $apSplat['SNMPCredentialName'] = $SNMPCredentialName }
            
            try {
                & $apExportScript @apSplat
                Write-Host "  [+] AP device export complete" -ForegroundColor Green
            }
            catch {
                throw "AP device export failed: $_"
            }
        }
        else {
            throw "AP device export script not found at $apExportScript"
        }
    }
}

Write-Host "`n=== Discovery Complete ===" -ForegroundColor Cyan

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBbEM1/oQPP7e7w
# ppkiU6M/6n1cNcQvewxkeCUhHaL2EqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCA0
# bdBNMw5irpB8vuLIg2fYJmlnnY/MJym5vO1G3Qxr0DANBgkqhkiG9w0BAQEFAASC
# AgBRyJGgQ1KJTFQBhWl5g8MQwCA54Jp92LlUdfLmzl6P20FPPfh+Ti67kGlntM/K
# QAoZO8G7bdln3AR/4gF+8TW9Z9Xj003Ht9CMJv0oPa+4MQ/nmqvDhga/pozTaKww
# HKTGA8oef413ADcjShWXzriMWlIQxVVrwWIWyVUrS7zeb4KfLYWIP/1uWa97qGcb
# IPiD8e9KWGC+Qmjo8Qg6PCQ/PUrh7rghwloCmsHei2p4OFPYrdnzW1it7uJw+KWs
# /asfawuQG3UpLdu9vU/sGhQPSi0Um7SmXS0SjZrCSLCeVVGijraYoL88Re+gTh2Q
# mtMveldu1GPPAYmjtj26FA4tUp71kvR9/jPJIg3vFfAa9qyQwfC46iebCOMyuQ/+
# M8IiD8BZWgJsDUcTBallrG2P6ljkQ3p9vVz8NaewYOniQmLo0elIt80tnWasL829
# SIi07T8XyOW/coTZ/0KRZ9P3gTq4VFltsG7hT3+NfWmxB1vjxOipddxqaZ/CKRkO
# f1dHwXtTHYIF6REe0kBJZ9qnRm9RToDXr3VscwEtL/uENatepN8hXoXSSvRoI6GS
# yvtIXP1lYQQV4WPrUt9EotTWvNLoFQvU4/VkJn7soHXEvWnV1gHCGN035qEc//fU
# baEakG/qcR66B/OHKzUL2lIsz545FPaweuZ4lgVopHeIeaGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTExNjUyNTdaMC8GCSqGSIb3DQEJBDEiBCDnItxRe4CD
# LUpBDG9u0pUtKUBKJTjgxsuF4M6JwijGADANBgkqhkiG9w0BAQEFAASCAgBs++WU
# hwLEBUbp2VWR/67eCXvVwfIOIWL8Nt4pYuhJbcPAUrxe38Wb/cATmklF1c1QrC9e
# R8DZcUXxjsTG9aRZtQiZ0M2dtoDQHrDwCzgDyThef/ihQ0JrUSiABaOwuxT/sY0B
# cCVkdRJVjT0HVtTRyfpoTPhhoci1314m+RAvcZxbwcLa6OTNb4uadqER3t+BgFTP
# F41NznjZJ+RzTI7MyMhYIUifLjsmjlc6P9QMna3FjezIFhCd7YdCbZh4JlxB5TLM
# l0ODAh+3kbCwaGpM5XeJN6plHknUVVkOOaufhGSBNYijoGQuXCSr4wzfWMOWCw8R
# qlrWaEr0q7h5hD6AgGwwC3b5Vauzg6t5HWXQr7zF3fkEQ6FSdIlNWoUn1SOigtbU
# vyMAuC5/wq/st9/XjlK8h8ON+dnJDpLLm9NuHsoDyG41Clq7JfqwRGOAGDR0MKhB
# dQdBuMDIN2v4w2v6L+GfqI8rzfYJD/MtQuYWISnGbPZSysbJpvMXgDmeaVHe4RDa
# 2NYmbRyRLutKmK8t6m6rzLt6ik1lrl/c/Eq5GzIaK4YGkvm8Ul6czven8JeCvB0a
# QYnFRNpaSz/TwwVdz8ZvBtkHOzzjeHPOer3IDjjVZP98hTqelPgAIq9nMI/PE2dV
# C6RIIqYl7JzX1Wlfiua2SZiOVkRs3uojePBYTw==
# SIG # End signature block
