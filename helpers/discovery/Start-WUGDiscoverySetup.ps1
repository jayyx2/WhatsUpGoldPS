<#
.SYNOPSIS
    Guided first-time setup wizard for WhatsUpGoldPS Discovery.

.DESCRIPTION
    Interactive wizard that walks a new user through the complete setup:

      Step 1 - WhatsUp Gold server connection (optional)
      Step 2 - Provider selection (which cloud/infra platforms to discover)
      Step 3 - Per-provider configuration (targets, credentials, auth methods)
      Step 4 - Test discovery run per provider
      Step 5 - Optionally schedule recurring discovery tasks
      Step 6 - Optionally schedule dashboard copy to WUG web console

    All credentials are stored in the local DPAPI-encrypted vault so
    future runs (interactive or scheduled) are seamless.

    Run this script once interactively. After that, providers can be
    run individually via Setup-*-Discovery.ps1 -NonInteractive, or
    on a schedule via Register-DiscoveryScheduledTask.ps1.

.PARAMETER SkipWUG
    Skip WhatsUp Gold server configuration (discovery-only mode).

.PARAMETER SkipTest
    Skip the test discovery run for each configured provider.

.PARAMETER SkipSchedule
    Skip the scheduled task registration prompts.

.PARAMETER OutputPath
    Output directory for discovery results and dashboards.
    Default: $env:LOCALAPPDATA\WhatsUpGoldPS\DiscoveryHelpers\Output

.EXAMPLE
    .\Start-WUGDiscoverySetup.ps1

    Full guided setup with all steps.

.EXAMPLE
    .\Start-WUGDiscoverySetup.ps1 -SkipWUG

    Set up providers for dashboard/export only (no WUG integration).

.EXAMPLE
    .\Start-WUGDiscoverySetup.ps1 -SkipTest -SkipSchedule

    Configure providers and credentials only; skip test runs and scheduling.

.NOTES
    Author  : jason@wug.ninja
    Created : 2025-07-14
    Requires: PowerShell 5.1+
#>
[CmdletBinding()]
param(
    [switch]$SkipWUG,
    [switch]$SkipTest,
    [switch]$SkipSchedule,
    [string]$OutputPath,

    # Vault scope for DPAPI credential encryption.
    # LocalMachine (default): any administrator or SYSTEM process on this machine
    #   can decrypt. Required for scheduled tasks running as SYSTEM.
    # CurrentUser: only your user account on this machine can decrypt.
    [ValidateSet('LocalMachine', 'CurrentUser')]
    [string]$VaultScope = 'LocalMachine'
)

# ============================================================================
# region  Init
# ============================================================================
$ErrorActionPreference = 'Stop'
$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent

# Dot-source shared helpers
. (Join-Path $scriptDir 'DiscoveryHelpers.ps1')

# Set vault scope before any credential operations
if ($VaultScope -eq 'LocalMachine') {
    $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
        [Security.Principal.WindowsBuiltInRole]::Administrator)
    if (-not $isAdmin) {
        Write-Host ''
        Write-Host '  [WARNING] LocalMachine vault requires administrator rights.' -ForegroundColor Yellow
        Write-Host '  Credentials will be readable by SYSTEM scheduled tasks ONLY if this' -ForegroundColor Yellow
        Write-Host '  wizard is run as Administrator. Re-run elevated for scheduled task support.' -ForegroundColor Yellow
        Write-Host '  Falling back to CurrentUser vault for this session.' -ForegroundColor DarkGray
        Write-Host ''
        $VaultScope = 'CurrentUser'
    }
}
Set-DiscoveryVaultScope -Scope $VaultScope
Write-Verbose "Vault scope: $VaultScope  Path: $script:DiscoveryVaultPath"

if (-not $OutputPath) {
    if ($VaultScope -eq 'LocalMachine') {
        $OutputPath = Join-Path $env:ProgramData 'WhatsUpGoldPS\Output'
    }
    else {
        $OutputPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output'
    }
}
if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}

# Provider metadata - defines what each provider needs
$providerDefs = [ordered]@{
    AWS      = @{
        Label       = 'Amazon Web Services (AWS)'
        Script      = 'Setup-AWS-Discovery.ps1'
        TargetLabel = 'AWS region(s) (comma-separated, or "all")'
        TargetDefault = 'all'
        TargetParam = 'Region'
        CredType    = 'AWSKeys'
        CredVault   = 'AWS.Credential'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Requires IAM Access Key + Secret Key with EC2/RDS/ELB read permissions.'
    }
    Azure    = @{
        Label       = 'Microsoft Azure'
        Script      = 'Setup-Azure-Discovery.ps1'
        TargetLabel = 'Subscription ID or name filter (blank = all subscriptions)'
        TargetDefault = ''
        TargetParam = 'SubscriptionFilter'
        CredType    = 'AzureSP'
        CredVault   = 'Azure'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Requires a Service Principal (App Registration) with Reader role.'
    }
    Bigleaf  = @{
        Label       = 'Bigleaf Networks'
        Script      = 'Setup-Bigleaf-Discovery.ps1'
        TargetLabel = 'Bigleaf API target'
        TargetDefault = 'bigleaf'
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = 'Bigleaf.Credential'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Requires Bigleaf portal username + password.'
    }
    CUCM     = @{
        Label       = 'Cisco Unified Communications Manager (CUCM)'
        Script      = 'Setup-CUCM-Discovery.ps1'
        TargetLabel = 'CUCM host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = $null
        CredVault   = 'CUCM.Snmp'
        AuthChoices = @(
            @{ Key = '1'; Label = 'SNMP v2c (community string)'; Value = 'SnmpV2' }
            @{ Key = '2'; Label = 'SNMP v3 (user/auth/privacy)'; Value = 'SnmpV3' }
            @{ Key = '0'; Label = 'SNMP v1 (community string)'; Value = 'SnmpV1' }
        )
        ApiPort     = $null
        Notes       = 'Runs on the WUG server using SharpSnmpLib and generates a phone inventory dashboard plus optional SNMPTable phone status monitors.'
    }
    CiscoWLC = @{
        Label       = 'Cisco Wireless LAN Controller (WLC)'
        Script      = 'Setup-CiscoWLC-Discovery.ps1'
        TargetLabel = 'WLC host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = $null
        CredVault   = 'CiscoWLC.Snmp'
        AuthChoices = @(
            @{ Key = '1'; Label = 'SNMP v2c (community string)'; Value = 'SnmpV2' }
            @{ Key = '2'; Label = 'SNMP v3 (user/auth/privacy)'; Value = 'SnmpV3' }
            @{ Key = '0'; Label = 'SNMP v1 (community string)'; Value = 'SnmpV1' }
        )
        ApiPort     = $null
        Notes       = 'Discovers APs, clients, WLANs via SNMP LWAPP MIBs. Generates wireless dashboard and optional WUG monitors.'
    }
    Docker   = @{
        Label       = 'Docker Hosts'
        Script      = 'Setup-Docker-Discovery.ps1'
        TargetLabel = 'Docker host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = $null
        CredVault   = $null
        AuthChoices = $null
        ApiPort     = 2375
        Notes       = 'Docker API must be exposed (default port 2375). No credentials needed.'
    }
    F5       = @{
        Label       = 'F5 BIG-IP'
        Script      = 'Setup-F5-Discovery.ps1'
        TargetLabel = 'F5 BIG-IP host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = $null
        AuthChoices = $null
        ApiPort     = 443
        Notes       = 'Requires iControl REST API access (admin or resource-admin role).'
    }
    Fortinet = @{
        Label       = 'Fortinet FortiGate'
        Script      = 'Setup-Fortinet-Discovery.ps1'
        TargetLabel = 'FortiGate host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'BearerToken'
        CredVault   = $null
        AuthChoices = $null
        ApiPort     = 443
        Notes       = 'Requires a REST API token from FortiGate (System > Administrators > REST API).'
    }
    UniFi = @{
        Label       = 'UniFi Network Controller'
        Script      = 'Setup-UniFi-Discovery.ps1'
        TargetLabel = 'Local UniFi OS console - IP or FQDN (single controller)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'BearerToken'
        CredVault   = $null
        AuthChoices = $null
        ApiPort     = 443
        Notes       = 'Uses the local read-only Network API key. WUG push stores that key in REST monitor templates and requires explicit opt-in; scheduled WUG pushes are disabled.'
    }
    GCP      = @{
        Label       = 'Google Cloud Platform (GCP)'
        Script      = 'Setup-GCP-Discovery.ps1'
        TargetLabel = 'GCP project ID(s) (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'FilePath'
        CredVault   = 'GCP.ServiceAccount'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Requires a service account JSON key file with Compute Viewer role.'
    }
    HyperV   = @{
        Label       = 'Microsoft Hyper-V'
        Script      = 'Setup-HyperV-Discovery.ps1'
        TargetLabel = 'Hyper-V host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = $null
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Requires WinRM/CIM access with Hyper-V admin permissions.'
    }
    LoadMaster = @{
        Label       = 'Kemp LoadMaster'
        Script      = 'Setup-LoadMaster-Discovery.ps1'
        TargetLabel = 'LoadMaster host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = $null
        CredVault   = $null
        AuthChoices = @(
            @{ Key = '1'; Label = 'API Key (recommended for WUG monitoring)'; Value = 'ApiKey'; CredType = 'BearerToken' }
            @{ Key = '2'; Label = 'bal:password (standalone discovery or Basic Auth)'; Value = 'Password'; CredType = 'PSCredential' }
        )
        ApiPort     = 443
        Notes       = 'Requires LoadMaster firmware 7.2.50+ for APIv2 JSON support.'
    }
    MSCluster = @{
        Label       = 'Microsoft Failover Cluster (WSFC/MSCS)'
        Script      = 'Setup-MSCluster-Discovery.ps1'
        TargetLabel = 'Any cluster node - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = 'Windows.WMI.Credential.1'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'One node discovers the whole cluster. Requires WMI/DCOM access with local admin rights. Node-local counters go on the nodes; clustered role availability goes on the role virtual IPs. Shares credentials with Windows Attributes.'
    }
    MSSQL    = @{
        Label       = 'Microsoft SQL Server (WMI performance counters)'
        Script      = 'Setup-MSSQL-Discovery.ps1'
        TargetLabel = 'SQL Server Windows host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = 'Windows.WMI.Credential.1'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Discovers SQL instances and databases over WMI and creates WMI Formatted performance monitors. Requires local admin rights. Shares credentials with Windows Attributes.'
    }
    Nutanix  = @{
        Label       = 'Nutanix AHV / Prism'
        Script      = 'Setup-Nutanix-Discovery.ps1'
        TargetLabel = 'Nutanix Prism Central host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = $null
        AuthChoices = $null
        ApiPort     = 9440
        Notes       = 'Requires Prism Central admin or viewer credentials.'
    }
    NvidiaSmi = @{
        Label       = 'NVIDIA GPU (nvidia-smi via SSH)'
        Script      = 'Setup-NvidiaSmi-Discovery.ps1'
        TargetLabel = 'Linux GPU host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = 'NvidiaSmi.Ssh'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Requires SSH access to Linux hosts with nvidia-smi installed. Creates WUG SSH performance monitors.'
    }
    OCI      = @{
        Label       = 'Oracle Cloud Infrastructure (OCI)'
        Script      = 'Setup-OCI-Discovery.ps1'
        TargetLabel = 'OCI tenancy OCID (or blank to use config file)'
        TargetDefault = ''
        TargetParam = 'TenancyId'
        CredType    = 'OCIConfig'
        CredVault   = 'OCI.Config'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Requires an OCI config file (~/.oci/config) with API signing key.'
    }
    Proxmox  = @{
        Label       = 'Proxmox VE'
        Script      = 'Setup-Proxmox-Discovery.ps1'
        TargetLabel = 'Proxmox host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = $null
        CredVault   = $null
        AuthChoices = @(
            @{ Key = '1'; Label = 'API Token (recommended for WUG monitoring)'; Value = 'Token'; CredType = 'BearerToken' }
            @{ Key = '2'; Label = 'Username + Password (standalone discovery only)'; Value = 'Password'; CredType = 'PSCredential' }
        )
        ApiPort     = 8006
        Notes       = 'API token: Datacenter > Permissions > API Tokens. Needs PVEAuditor role.'
    }
    Redfish  = @{
        Label       = 'Redfish BMC (HPE iLO, Dell iDRAC, Lenovo XCC, Supermicro)'
        Script      = 'Setup-Redfish-Discovery.ps1'
        TargetLabel = 'BMC address(es) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = $null
        AuthChoices = $null
        ApiPort     = 443
        Notes       = 'Requires a read-only BMC account. The default deep walk takes about two minutes per BMC.'
    }
    NetworkNeighbors = @{
        Label       = 'Network Neighbors (BGP, EIGRP, CDP, LLDP via SNMP)'
        Script      = 'Setup-NetworkNeighbors-Discovery.ps1'
        TargetLabel = 'Router/switch address(es) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = $null
        CredVault   = 'Cisco.Snmp'
        AuthChoices = @(
            @{ Key = '1'; Label = 'SNMP v2c (community string)'; Value = 'SnmpV2' }
            @{ Key = '2'; Label = 'SNMP v3 (user/auth/privacy)'; Value = 'SnmpV3' }
            @{ Key = '0'; Label = 'SNMP v1 (community string)'; Value = 'SnmpV1' }
        )
        ApiPort     = $null
        Notes       = 'Walks BGP4, EIGRP, CDP and LLDP MIBs. Creates SNMP table monitors per protocol and a BGP established monitor per peer.'
    }
    Certificates = @{
        Label       = 'TLS Certificates (expiry and trust)'
        Script      = 'Setup-Certificates-Discovery.ps1'
        TargetLabel = 'Host(s) serving TLS - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = $null
        CredVault   = $null
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Probes ports 443 and 8443 by default. Creates a WUG Certificate monitor per endpoint. No credentials needed.'
    }
    Linux    = @{
        Label       = 'Linux Hosts (SSH compliance: NTP, patches, disks, systemd)'
        Script      = 'Setup-Linux-Discovery.ps1'
        TargetLabel = 'Linux host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = 'Linux.Ssh'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Requires SSH access. Creates WUG SSH active and performance monitors plus Linux.* attributes.'
    }
    ConfigDrift = @{
        Label       = 'Configuration Drift (SSH baseline, diff and policy)'
        Script      = 'Setup-ConfigDrift-Discovery.ps1'
        TargetLabel = 'Cisco IOS device(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = 'ConfigDrift.Ssh'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Pulls running configs over SSH (cisco-ios profile by default). First run stores the baseline; later runs publish ConfigDrift.* attributes.'
    }
    VMware   = @{
        Label       = 'VMware vCenter / ESXi'
        Script      = 'Setup-VMware-Discovery.ps1'
        TargetLabel = 'vCenter or ESXi host - IP or FQDN'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = $null
        AuthChoices = $null
        ApiPort     = 443
        Notes       = 'Requires vSphere API access (read-only role sufficient for discovery).'
    }
    WindowsAttributes = @{
        Label       = 'Windows Attributes (WMI inventory)'
        Script      = 'Setup-WindowsAttributes-Discovery.ps1'
        TargetLabel = 'Windows host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = 'Windows.WMI.Credential.1'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Requires WMI/DCOM or WinRM access with local admin permissions.'
    }
    WindowsDiskIO = @{
        Label       = 'Windows Disk IO (WMI performance monitors)'
        Script      = 'Setup-WindowsDiskIO-Discovery.ps1'
        TargetLabel = 'Windows host(s) - IP or FQDN (comma-separated)'
        TargetDefault = ''
        TargetParam = 'Target'
        CredType    = 'PSCredential'
        CredVault   = 'Windows.WMI.Credential.1'
        AuthChoices = $null
        ApiPort     = $null
        Notes       = 'Requires WMI/DCOM or WinRM access with local admin permissions. Shares credentials with Windows Attributes.'
    }
}
# endregion

# ============================================================================
# region  Helper: section header
# ============================================================================
function Write-WizardHeader {
    param([string]$Title, [string]$Step)
    Write-Host ''
    Write-Host '  =================================================================' -ForegroundColor DarkCyan
    if ($Step) {
        Write-Host "   STEP $Step - $Title" -ForegroundColor Cyan
    }
    else {
        Write-Host "   $Title" -ForegroundColor Cyan
    }
    Write-Host '  =================================================================' -ForegroundColor DarkCyan
    Write-Host ''
}

function Write-WizardNote {
    param([string]$Text)
    Write-Host "  $Text" -ForegroundColor Gray
}
# endregion

# ============================================================================
# region  Banner
# ============================================================================
Clear-Host
Write-Host ''
Write-Host '  =================================================================' -ForegroundColor Cyan
Write-Host '   WhatsUpGoldPS Discovery - First-Time Setup Wizard' -ForegroundColor White
Write-Host '  =================================================================' -ForegroundColor Cyan
Write-Host ''
Write-Host '  This wizard will walk you through:' -ForegroundColor White
Write-Host ''
Write-Host '    1. WhatsUp Gold server connection' -ForegroundColor White
Write-Host '    2. Select discovery providers (cloud + infrastructure)' -ForegroundColor White
Write-Host '    3. Configure targets and credentials for each provider' -ForegroundColor White
Write-Host '    4. Test discovery for each provider' -ForegroundColor White
Write-Host '    5. Schedule recurring discovery tasks' -ForegroundColor White
Write-Host '    6. Schedule dashboard copy to WUG web console' -ForegroundColor White
Write-Host ''
Write-Host '  All credentials are encrypted in a local DPAPI vault.' -ForegroundColor Gray
Write-Host '  You can re-run this wizard at any time to add/change providers.' -ForegroundColor Gray
Write-Host ''
Write-Host '  Press Ctrl+C at any time to exit.' -ForegroundColor DarkGray
Write-Host ''
$null = Read-Host -Prompt '  Press Enter to begin'
# endregion

# ============================================================================
# region  STEP 1 - WUG Server
# ============================================================================
$wugConfigured = $false
$wugServer = $null

if (-not $SkipWUG) {
    Write-WizardHeader -Title 'WhatsUp Gold Server Connection' -Step '1'

    Write-Host '  Do you want to connect to a WhatsUp Gold server?' -ForegroundColor Cyan
    Write-Host '  This enables pushing discovered devices and monitors into WUG.' -ForegroundColor Gray
    Write-Host '  (You can skip this and use dashboards/exports only)' -ForegroundColor Gray
    Write-Host ''
    Write-Host '  [Y] Yes - configure WUG server connection' -ForegroundColor White
    Write-Host '  [N] No  - discovery-only mode (dashboards, JSON, CSV)' -ForegroundColor White
    Write-Host ''
    $wugChoice = Read-Host -Prompt '  Choice [Y/N, default: Y]'

    if ($wugChoice -notmatch '^[Nn]') {
        # Use the existing vault-backed credential resolver
        $wugResolved = Resolve-DiscoveryCredential -Name 'WUG.Server' -CredType WUGServer -ProviderLabel 'WhatsUp Gold'
        if ($wugResolved) {
            $wugConfigured = $true
            # Parse the stored connection to get the server address
            if ($wugResolved -is [hashtable] -and $wugResolved.Server) {
                $wugServer = $wugResolved.Server
            }
            elseif ($wugResolved -is [string] -and $wugResolved -match '\|') {
                $parts = $wugResolved -split '\|'
                $wugServer = $parts[0]
            }
            Write-Host ''
            Write-Host '  WUG server connection configured and saved to vault.' -ForegroundColor Green
        }
        else {
            Write-Host ''
            Write-Host '  WUG server not configured. You can still use dashboards and exports.' -ForegroundColor Yellow
        }
    }
    else {
        Write-Host ''
        Write-Host '  Skipped WUG server setup. You can configure it later by running:' -ForegroundColor Yellow
        Write-Host '    Connect-WUGServer' -ForegroundColor Gray
        Write-Host '  or re-running this wizard.' -ForegroundColor Gray
    }
}
else {
    Write-Host ''
    Write-WizardNote 'WUG server setup skipped (-SkipWUG).'
}
# endregion

# ============================================================================
# region  STEP 2 - Provider Selection
# ============================================================================
Write-WizardHeader -Title 'Select Discovery Providers' -Step '2'

Write-Host '  Which platforms do you want to discover?' -ForegroundColor Cyan
Write-Host '  Enter the numbers separated by commas (e.g. 1,4,11)' -ForegroundColor Gray
Write-Host ''

$providerKeys = @($providerDefs.Keys)
for ($i = 0; $i -lt $providerKeys.Count; $i++) {
    $key = $providerKeys[$i]
    $def = $providerDefs[$key]
    $num = '{0,2}' -f ($i + 1)
    Write-Host "  [$num] $($def.Label)" -ForegroundColor White
}
Write-Host ''
Write-Host '  [ A] All providers' -ForegroundColor DarkGray
Write-Host ''

$selInput = Read-Host -Prompt '  Selection'
$selectedProviders = @()

if ($selInput -match '^[Aa]') {
    $selectedProviders = $providerKeys
}
else {
    $nums = $selInput -split '[,\s]+' | Where-Object { $_ -match '^\d+$' } | ForEach-Object { [int]$_ }
    foreach ($n in $nums) {
        if ($n -ge 1 -and $n -le $providerKeys.Count) {
            $selectedProviders += $providerKeys[$n - 1]
        }
    }
}

if ($selectedProviders.Count -eq 0) {
    Write-Host ''
    Write-Host '  No providers selected. Exiting.' -ForegroundColor Yellow
    return
}

Write-Host ''
Write-Host "  Selected $($selectedProviders.Count) provider(s):" -ForegroundColor Green
foreach ($sp in $selectedProviders) {
    Write-Host "    - $($providerDefs[$sp].Label)" -ForegroundColor White
}
# endregion

# ============================================================================
# region  STEP 3 - Per-Provider Configuration
# ============================================================================
Write-WizardHeader -Title 'Configure Providers' -Step '3'

$providerConfigs = @{}

foreach ($provKey in $selectedProviders) {
    $def = $providerDefs[$provKey]

    Write-Host ''
    Write-Host "  --- $($def.Label) ---" -ForegroundColor Cyan
    if ($def.Notes) {
        Write-Host "  $($def.Notes)" -ForegroundColor Gray
    }
    Write-Host ''

    # --- Target ---
    $targetValue = $null
    if ($def.TargetLabel) {
        $prompt = "  $($def.TargetLabel)"
        if ($def.TargetDefault) {
            $prompt += " [default: $($def.TargetDefault)]"
        }
        $targetInput = Read-Host -Prompt $prompt
        if ([string]::IsNullOrWhiteSpace($targetInput)) {
            $targetValue = $def.TargetDefault
        }
        else {
            $targetValue = $targetInput
        }

        if ([string]::IsNullOrWhiteSpace($targetValue) -and $provKey -notin @('Azure', 'OCI')) {
            Write-Host '  No target specified - skipping this provider.' -ForegroundColor Yellow
            continue
        }
    }

    # --- Auth method (Proxmox-style multi-choice) ---
    $authMethod = $null
    $credType = $def.CredType
    if ($def.AuthChoices) {
        Write-Host ''
        Write-Host '  Authentication method:' -ForegroundColor Cyan
        foreach ($ac in $def.AuthChoices) {
            Write-Host "    [$($ac.Key)] $($ac.Label)" -ForegroundColor White
        }
        Write-Host ''
        $authInput = Read-Host -Prompt "  Choice [default: $($def.AuthChoices[0].Key)]"
        if ([string]::IsNullOrWhiteSpace($authInput)) { $authInput = $def.AuthChoices[0].Key }
        $selected = $def.AuthChoices | Where-Object { $_.Key -eq $authInput }
        if ($selected) {
            $authMethod = $selected.Value
            $credType = $selected.CredType
        }
        else {
            $authMethod = $def.AuthChoices[0].Value
            $credType = $def.AuthChoices[0].CredType
        }
    }

    $snmpProfile = $null
    if ($provKey -in @('CUCM', 'CiscoWLC', 'NetworkNeighbors')) {
        $profileInput = Read-Host -Prompt "  SNMP vault profile name [default: $($def.CredVault)]"
        $snmpProfile = if ([string]::IsNullOrWhiteSpace($profileInput)) { $def.CredVault } else { $profileInput.Trim() }
        if ($snmpProfile -notmatch '^[\w\-\.]+$') {
            Write-Host "  Invalid SNMP profile name; skipping $provKey." -ForegroundColor Yellow
            continue
        }
    }

    # --- API port ---
    $apiPort = $def.ApiPort
    if ($apiPort) {
        $portInput = Read-Host -Prompt "  API port [default: $apiPort]"
        if ($portInput -match '^\d+$') { $apiPort = [int]$portInput }
    }

    # --- Credentials ---
    $credResolved = $null
    if ($provKey -in @('CUCM', 'CiscoWLC', 'NetworkNeighbors')) {
        try {
            $snmpVersion = switch ($authMethod) { 'SnmpV1' { 1 } 'SnmpV3' { 3 } default { 2 } }
            $snmpArgs = @{
                Target = @($targetValue -split ',' | ForEach-Object { $_.Trim() })
                SnmpVersion = $snmpVersion
                SnmpProfile = $snmpProfile
                Action = 'None'
                CollectCredentialsOnly = $true
                ErrorAction = 'Stop'
            }
            if ($provKey -eq 'CiscoWLC') { $snmpArgs.Community = '' }
            & (Join-Path $scriptDir $def.Script) @snmpArgs
        }
        catch {
            Write-Host "  Error resolving credential for ${provKey}: $_" -ForegroundColor Red
            Write-Host "  Skipping $provKey." -ForegroundColor Yellow
            continue
        }
    }
    if ($credType) {
        # Build vault name
        $vaultName = $def.CredVault
        if (-not $vaultName) {
            # Dynamic vault name based on first target
            $firstTarget = if ($targetValue -match ',') { ($targetValue -split ',')[0].Trim() } else { $targetValue }
            if ($provKey -eq 'Fortinet') {
                $vaultName = "FortiGate.$firstTarget"
            }
            elseif ($authMethod -eq 'Token') {
                $vaultName = "$provKey.$firstTarget.Token"
            }
            elseif ($credType -eq 'BearerToken') {
                $vaultName = "$provKey.$firstTarget.Token"
            }
            else {
                $vaultName = "$provKey.$firstTarget.Credential"
            }
        }

        Write-Host ''
        $credSplat = @{
            Name          = $vaultName
            CredType      = $credType
            ProviderLabel = $provKey
        }
        try {
            $credResolved = Resolve-DiscoveryCredential @credSplat
        }
        catch {
            Write-Host "  Error resolving credential for ${provKey}: $_" -ForegroundColor Red
            Write-Host "  Skipping $provKey." -ForegroundColor Yellow
            continue
        }
        if (-not $credResolved) {
            Write-Host "  Credential not provided - skipping $provKey." -ForegroundColor Yellow
            continue
        }
        Write-Host ''
    }

    # Store config
    $providerConfigs[$provKey] = @{
        Target     = $targetValue
        AuthMethod = $authMethod
        ApiPort    = $apiPort
        CredType   = $credType
        Credential = $credResolved
        SnmpProfile = $snmpProfile
        Script     = Join-Path $scriptDir $def.Script
    }

    Write-Host "  $provKey configured." -ForegroundColor Green
}

if ($providerConfigs.Count -eq 0) {
    Write-Host ''
    Write-Host '  No providers were fully configured. Exiting.' -ForegroundColor Yellow
    return
}

Write-Host ''
Write-Host "  $($providerConfigs.Count) provider(s) configured successfully." -ForegroundColor Green
# endregion

# ============================================================================
# region  STEP 4 - Test Discovery
# ============================================================================
if (-not $SkipTest) {
    Write-WizardHeader -Title 'Test Discovery Run' -Step '4'

    Write-Host '  Run a test discovery for each configured provider?' -ForegroundColor Cyan
    Write-Host '  This verifies connectivity and credentials are working.' -ForegroundColor Gray
    Write-Host ''
    Write-Host '  [Y] Yes - run test discovery (recommended)' -ForegroundColor White
    Write-Host '  [N] No  - skip testing' -ForegroundColor White
    Write-Host ''
    $testChoice = Read-Host -Prompt '  Choice [Y/N, default: Y]'

    if ($testChoice -notmatch '^[Nn]') {
        foreach ($provKey in $providerConfigs.Keys) {
            $cfg = $providerConfigs[$provKey]
            Write-Host ''
            Write-Host "  Testing $provKey..." -ForegroundColor Cyan

            try {
                $runArgs = @{
                    Action     = 'Dashboard'
                    OutputPath = $OutputPath
                }
                # SNMP-based providers handle their own credential prompts during first run
                # and save to vault. Other providers already have creds resolved.
                $snmpProviders = @('CUCM', 'CiscoWLC', 'NetworkNeighbors')
                if ($provKey -notin $snmpProviders) {
                    $runArgs['NonInteractive'] = $true
                }

                # Add target
                $targetParam = $providerDefs[$provKey].TargetParam
                if ($targetParam -and $cfg.Target) {
                    if ($cfg.Target -match ',') {
                        $runArgs[$targetParam] = ($cfg.Target -split ',' | ForEach-Object { $_.Trim() })
                    }
                    else {
                        $runArgs[$targetParam] = $cfg.Target
                    }
                }

                # Add auth method (SNMP providers use -SnmpVersion instead of -AuthMethod)
                if ($cfg.AuthMethod) {
                    if ($provKey -in $snmpProviders) {
                        switch ($cfg.AuthMethod) {
                            'SnmpV2' { $runArgs['SnmpVersion'] = 2 }
                            'SnmpV3' { $runArgs['SnmpVersion'] = 3 }
                            'SnmpV1' { $runArgs['SnmpVersion'] = 1 }
                        }
                        if ($cfg.SnmpProfile) { $runArgs['SnmpProfile'] = $cfg.SnmpProfile }
                    }
                    else {
                        $runArgs['AuthMethod'] = $cfg.AuthMethod
                    }
                }

                # Add API port (CUCM doesn't use this - SnmpPort is defaulted internally)
                if ($cfg.ApiPort) {
                    $runArgs['ApiPort'] = $cfg.ApiPort
                }

                # Extract TenantId for Azure (stored in PSCredential UserName as "TenantId|AppId")
                if ($provKey -eq 'Azure' -and $cfg.Credential -is [PSCredential]) {
                    $azParts = $cfg.Credential.UserName -split '\|', 2
                    if ($azParts.Count -ge 1 -and $azParts[0]) {
                        $runArgs['TenantId'] = $azParts[0]
                    }
                }

                $testErrors = @()
                & $cfg.Script @runArgs -ErrorVariable testErrors
                if ($testErrors.Count -gt 0) {
                    throw "Discovery emitted $($testErrors.Count) error(s): $($testErrors[0])"
                }

                Write-Host "  $provKey - test passed." -ForegroundColor Green
                $providerConfigs[$provKey]['TestPassed'] = $true
            }
            catch {
                Write-Host "  $provKey - test FAILED: $_" -ForegroundColor Red
                $providerConfigs[$provKey]['TestPassed'] = $false
            }
        }

        # Summary
        Write-Host ''
        Write-Host '  Test Results:' -ForegroundColor Cyan
        foreach ($provKey in $providerConfigs.Keys) {
            $status = if ($providerConfigs[$provKey]['TestPassed']) { 'PASS' } else { 'FAIL' }
            $color  = if ($providerConfigs[$provKey]['TestPassed']) { 'Green' } else { 'Red' }
            Write-Host "    $provKey : $status" -ForegroundColor $color
        }
    }
    else {
        Write-Host '  Skipped test discovery.' -ForegroundColor DarkGray
    }
}
else {
    Write-WizardNote 'Test discovery skipped (-SkipTest).'
}
# endregion

# ============================================================================
# region  STEP 5 - Schedule Discovery Tasks
# ============================================================================
if (-not $SkipSchedule) {
    Write-WizardHeader -Title 'Schedule Recurring Discovery' -Step '5'

    Write-Host '  Do you want to schedule automatic recurring discovery?' -ForegroundColor Cyan
    Write-Host '  This creates Windows Scheduled Tasks that run discovery' -ForegroundColor Gray
    Write-Host '  on a schedule using your saved vault credentials.' -ForegroundColor Gray
    Write-Host ''
    Write-Host '  [Y] Yes - schedule tasks' -ForegroundColor White
    Write-Host '  [N] No  - skip scheduling (run manually)' -ForegroundColor White
    Write-Host ''
    $schedChoice = Read-Host -Prompt '  Choice [Y/N, default: N]'

    if ($schedChoice -match '^[Yy]') {
        # Check if running as Administrator (required for Register-ScheduledTask)
        $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
            [Security.Principal.WindowsBuiltInRole]::Administrator
        )
        if (-not $isAdmin) {
            Write-Host ''
            Write-Host '  NOTE: A UAC elevation prompt will appear to register the tasks.' -ForegroundColor Yellow
        }

        # Choose action for scheduled runs
        Write-Host ''
        Write-Host '  What should scheduled discovery do?' -ForegroundColor Cyan
        Write-Host '  [1] Push to WUG (create/update devices + monitors)' -ForegroundColor White
        Write-Host '  [2] Generate dashboards only' -ForegroundColor White
        Write-Host '  [3] Dashboard + Push to WUG' -ForegroundColor White
        Write-Host '  [4] Export JSON' -ForegroundColor White
        Write-Host ''
        $actionChoice = Read-Host -Prompt '  Choice [1-4, default: 3]'
        $schedAction = switch ($actionChoice) {
            '1' { 'PushToWUG' }
            '2' { 'Dashboard' }
            '4' { 'ExportJSON' }
            default { 'DashboardAndPush' }
        }

        # Choose frequency
        Write-Host ''
        Write-Host '  How often should discovery run?' -ForegroundColor Cyan
        Write-Host '  [1] Every hour' -ForegroundColor White
        Write-Host '  [2] Every 2 hours' -ForegroundColor White
        Write-Host '  [3] Every 4 hours' -ForegroundColor White
        Write-Host '  [4] Daily at a set time' -ForegroundColor White
        Write-Host ''
        $freqChoice = Read-Host -Prompt '  Choice [1-4, default: 2]'

        $schedTrigger = 'Hourly'
        $schedInterval = 120
        $schedTime = '02:00'

        switch ($freqChoice) {
            '1' { $schedInterval = 60 }
            '3' { $schedInterval = 240 }
            '4' {
                $schedTrigger = 'Daily'
                $timeInput = Read-Host -Prompt '  Time of day (HH:mm) [default: 02:00]'
                if ($timeInput -match '^\d{1,2}:\d{2}$') { $schedTime = $timeInput }
            }
            default { $schedInterval = 120 }
        }

        # Register task for each provider
        $regScript = Join-Path $scriptDir 'Register-DiscoveryScheduledTask.ps1'

        if (-not (Test-Path $regScript)) {
            Write-Host "  Register-DiscoveryScheduledTask.ps1 not found. Skipping." -ForegroundColor Yellow
        }
        else {
            if ($isAdmin) {
                # Already elevated — register directly
                foreach ($provKey in $providerConfigs.Keys) {
                    $cfg = $providerConfigs[$provKey]
                    Write-Host ''
                    Write-Host "  Registering scheduled task for $provKey..." -ForegroundColor Cyan

                    try {
                        $regArgs = @{
                            Mode        = 'Provider'
                            Provider    = $provKey
                            Action      = $schedAction
                            TriggerType = $schedTrigger
                            OutputPath  = $OutputPath
                        }
                        if ($VaultScope -eq 'LocalMachine') {
                            $regArgs['UseSystemVault']    = $true
                            $regArgs['SkipVaultPopulate'] = $true
                        }
                        if ($provKey -eq 'Azure') {
                            if ($cfg.Credential -isnot [PSCredential] -or $cfg.Credential.UserName -notmatch '^[^|]+\|') {
                                throw 'Azure tenant ID could not be resolved from the service principal credential.'
                            }
                            $regArgs['Target'] = @(($cfg.Credential.UserName -split '\|', 2)[0])
                            if ($cfg.Target) { $regArgs['AzureSubscriptionFilter'] = $cfg.Target }
                        }
                        elseif ($cfg.Target) {
                            if ($cfg.Target -match ',') {
                                $regArgs['Target'] = ($cfg.Target -split ',' | ForEach-Object { $_.Trim() })
                            }
                            else {
                                $regArgs['Target'] = @($cfg.Target)
                            }
                        }
                        if ($cfg.AuthMethod) {
                            $regArgs['AuthMethod'] = $cfg.AuthMethod
                        }
                        if ($cfg.SnmpProfile) { $regArgs['SnmpProfile'] = $cfg.SnmpProfile }
                        if ($cfg.ApiPort) { $regArgs['ApiPort'] = $cfg.ApiPort }
                        if ($wugServer) {
                            $regArgs['WUGServer'] = $wugServer
                        }
                        if ($schedTrigger -eq 'Hourly') {
                            $regArgs['RepeatIntervalMinutes'] = $schedInterval
                        }
                        else {
                            $regArgs['TimeOfDay'] = $schedTime
                        }

                        & $regScript @regArgs
                        Write-Host "  $provKey - task registered." -ForegroundColor Green
                    }
                    catch {
                        Write-Host "  $provKey - failed to register task: $_" -ForegroundColor Red
                    }
                }
            }
            else {
                # Not elevated — build temporary script and self-elevate via UAC
                Write-Host ''
                Write-Host '  Launching elevated prompt to register tasks...' -ForegroundColor Cyan

                $tempScript = Join-Path $env:TEMP "DiscoverySyncRegister_$(Get-Date -Format yyyyMMdd_HHmmss).ps1"
                $sl = [System.Collections.Generic.List[string]]::new()
                [void]$sl.Add('# Elevated scheduled task registration')
                [void]$sl.Add("`$ErrorActionPreference = 'Stop'")
                [void]$sl.Add("`$regScript = '$($regScript -replace "'","''")'")
                [void]$sl.Add('')

                foreach ($provKey in $providerConfigs.Keys) {
                    $cfg = $providerConfigs[$provKey]
                    [void]$sl.Add("Write-Host '  Registering $provKey...' -ForegroundColor Cyan")
                    [void]$sl.Add('try {')
                    [void]$sl.Add("    `$a = @{")
                    [void]$sl.Add("        Mode        = 'Provider'")
                    [void]$sl.Add("        Provider    = '$provKey'")
                    [void]$sl.Add("        Action      = '$schedAction'")
                    [void]$sl.Add("        TriggerType = '$schedTrigger'")
                    [void]$sl.Add("        OutputPath  = '$($OutputPath -replace "'","''")'")
                    [void]$sl.Add('    }')
                    if ($provKey -eq 'Azure') {
                        if ($cfg.Credential -isnot [PSCredential] -or $cfg.Credential.UserName -notmatch '^[^|]+\|') {
                            Write-Host '  Azure tenant ID could not be resolved; skipping task.' -ForegroundColor Red
                            [void]$sl.Add("    throw 'Azure tenant ID could not be resolved from the service principal credential.'")
                        }
                        else {
                            $tenant = ($cfg.Credential.UserName -split '\|', 2)[0] -replace "'", "''"
                            [void]$sl.Add("    `$a['Target'] = @('$tenant')")
                            if ($cfg.Target) {
                                $subscription = $cfg.Target -replace "'", "''"
                                [void]$sl.Add("    `$a['AzureSubscriptionFilter'] = '$subscription'")
                            }
                        }
                    }
                    elseif ($cfg.Target) {
                        if ($cfg.Target -match ',') {
                            $tArr = ($cfg.Target -split ',' | ForEach-Object { "'$($_.Trim())'" }) -join ', '
                            [void]$sl.Add("    `$a['Target'] = @($tArr)")
                        }
                        else {
                            [void]$sl.Add("    `$a['Target'] = @('$($cfg.Target)')")
                        }
                    }
                    if ($cfg.AuthMethod) {
                        [void]$sl.Add("    `$a['AuthMethod'] = '$($cfg.AuthMethod)'")
                    }
                    if ($cfg.SnmpProfile) {
                        [void]$sl.Add("    `$a['SnmpProfile'] = '$($cfg.SnmpProfile -replace "'","''")'")
                    }
                    if ($cfg.ApiPort) { [void]$sl.Add("    `$a['ApiPort'] = $($cfg.ApiPort)") }
                    if ($wugServer) {
                        [void]$sl.Add("    `$a['WUGServer'] = '$wugServer'")
                    }
                    if ($schedTrigger -eq 'Hourly') {
                        [void]$sl.Add("    `$a['RepeatIntervalMinutes'] = $schedInterval")
                    }
                    else {
                        [void]$sl.Add("    `$a['TimeOfDay'] = '$schedTime'")
                    }
                    [void]$sl.Add('    & $regScript @a')
                    [void]$sl.Add("    Write-Host '  $provKey - task registered.' -ForegroundColor Green")
                    [void]$sl.Add('} catch {')
                    [void]$sl.Add("    Write-Host `"  $provKey - FAILED: `$_`" -ForegroundColor Red")
                    [void]$sl.Add('}')
                    [void]$sl.Add('')
                }

                [void]$sl.Add("Write-Host ''")
                [void]$sl.Add("Write-Host '  Press Enter to close...' -ForegroundColor Gray")
                [void]$sl.Add('Read-Host')

                ($sl -join "`r`n") | Set-Content -Path $tempScript -Encoding UTF8

                try {
                    Start-Process powershell -Verb RunAs -ArgumentList @(
                        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $tempScript
                    ) -Wait
                    Write-Host '  Elevated registration complete.' -ForegroundColor Green
                }
                catch {
                    Write-Host "  Failed to launch elevated prompt: $_" -ForegroundColor Red
                    Write-Host '  Run this wizard as Administrator to register tasks.' -ForegroundColor Yellow
                }
                finally {
                    Remove-Item $tempScript -ErrorAction SilentlyContinue
                }
            }
        }
    }
    else {
        Write-Host '  Skipped scheduling. You can schedule later with:' -ForegroundColor DarkGray
        Write-Host '    .\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider <name> ...' -ForegroundColor Gray
    }
}
else {
    Write-WizardNote 'Scheduling skipped (-SkipSchedule).'
}
# endregion

# ============================================================================
# region  STEP 6 - Dashboard Copy Task
# ============================================================================
if (-not $SkipSchedule) {
    Write-WizardHeader -Title 'Dashboard Copy to WUG Web Console' -Step '6'

    Write-Host '  Do you want to automatically copy dashboard HTML files' -ForegroundColor Cyan
    Write-Host '  to the WUG web console so they are accessible via browser?' -ForegroundColor Gray
    Write-Host '  (e.g. https://wugserver/NmConsole/dashboards/Proxmox-Dashboard.html)' -ForegroundColor Gray
    Write-Host ''
    Write-Host '  [Y] Yes - schedule dashboard copy' -ForegroundColor White
    Write-Host '  [N] No  - skip' -ForegroundColor White
    Write-Host ''
    $dashChoice = Read-Host -Prompt '  Choice [Y/N, default: Y]'

    if ($dashChoice -notmatch '^[Nn]') {
        $copyScript = Join-Path $scriptDir 'Copy-WUGDashboardReports.ps1'

        if (-not (Test-Path $copyScript)) {
            Write-Host '  Copy-WUGDashboardReports.ps1 not found. Skipping.' -ForegroundColor Yellow
        }
        else {
            # Detect or ask for NmConsole path
            $nmCandidates = @(
                "${env:ProgramFiles(x86)}\Ipswitch\WhatsUp\Html\NmConsole"
                "${env:ProgramFiles}\Ipswitch\WhatsUp\Html\NmConsole"
            )
            $nmPath = $nmCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1

            if (-not $nmPath) {
                Write-Host '  WUG NmConsole directory not found at default locations.' -ForegroundColor Yellow
                $nmInput = Read-Host -Prompt '  Enter the NmConsole path (or press Enter to use default)'
                if ($nmInput) {
                    $nmPath = $nmInput
                }
                else {
                    $nmPath = "${env:ProgramFiles(x86)}\Ipswitch\WhatsUp\Html\NmConsole"
                }
            }

            Write-Host "  Destination: $nmPath" -ForegroundColor White
            Write-Host ''

            # Check if running as Administrator
            $isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
                [Security.Principal.WindowsBuiltInRole]::Administrator
            )

            if ($isAdmin) {
                try {
                    $copyArgs = @{
                        Register    = $true
                        SourcePath  = $OutputPath
                        Destination = $nmPath
                    }
                    & $copyScript @copyArgs
                    Write-Host '  Dashboard copy task registered.' -ForegroundColor Green
                }
                catch {
                    Write-Host "  Failed to register dashboard copy task: $_" -ForegroundColor Red
                }
            }
            else {
                Write-Host '  Launching elevated prompt to register copy task...' -ForegroundColor Yellow

                $tempScript = Join-Path $env:TEMP "DashboardCopyRegister_$(Get-Date -Format yyyyMMdd_HHmmss).ps1"
                $cmd = @(
                    "`$copyScript = '$($copyScript -replace "'","''")'",
                    'try {',
                    "    & `$copyScript -Register -SourcePath '$($OutputPath -replace "'","''")' -Destination '$($nmPath -replace "'","''")'",
                    "    Write-Host '  Dashboard copy task registered.' -ForegroundColor Green",
                    '} catch {',
                    "    Write-Host `"  FAILED: `$_`" -ForegroundColor Red",
                    '}',
                    "Write-Host ''",
                    "Write-Host '  Press Enter to close...' -ForegroundColor Gray",
                    'Read-Host'
                ) -join "`r`n"
                $cmd | Set-Content -Path $tempScript -Encoding UTF8

                try {
                    Start-Process powershell -Verb RunAs -ArgumentList @(
                        '-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $tempScript
                    ) -Wait
                    Write-Host '  Elevated registration complete.' -ForegroundColor Green
                }
                catch {
                    Write-Host "  Failed to launch elevated prompt: $_" -ForegroundColor Red
                    Write-Host "  Manual: .\Copy-WUGDashboardReports.ps1 -SourcePath '$OutputPath' -Destination '$nmPath'" -ForegroundColor Gray
                }
                finally {
                    Remove-Item $tempScript -ErrorAction SilentlyContinue
                }
            }
        }
    }
    else {
        Write-Host '  Skipped dashboard copy scheduling.' -ForegroundColor DarkGray
        Write-Host "  Manual: .\Copy-WUGDashboardReports.ps1" -ForegroundColor Gray
    }
}
# endregion

# ============================================================================
# region  Summary
# ============================================================================
Write-Host ''
Write-Host '  =================================================================' -ForegroundColor Cyan
Write-Host '   Setup Complete!' -ForegroundColor Green
Write-Host '  =================================================================' -ForegroundColor Cyan
Write-Host ''

if ($wugConfigured) {
    Write-Host '  WUG Server     : Configured (saved in vault)' -ForegroundColor Green
}
else {
    Write-Host '  WUG Server     : Not configured (discovery-only mode)' -ForegroundColor Yellow
}

Write-Host "  Providers      : $($providerConfigs.Count) configured" -ForegroundColor White
foreach ($provKey in $providerConfigs.Keys) {
    $testLabel = ''
    if ($providerConfigs[$provKey].ContainsKey('TestPassed')) {
        $testLabel = if ($providerConfigs[$provKey]['TestPassed']) { ' (tested OK)' } else { ' (test failed)' }
    }
    Write-Host "    - $provKey$testLabel" -ForegroundColor White
}

Write-Host "  Output dir     : $OutputPath" -ForegroundColor White
Write-Host "  Credential vault: $env:LOCALAPPDATA\WhatsUpGoldPS\DiscoveryHelpers\Vault" -ForegroundColor White
Write-Host ''
Write-Host '  What to do next:' -ForegroundColor Cyan
Write-Host ''
Write-Host '  Run a single provider:' -ForegroundColor White
Write-Host '    .\Setup-Proxmox-Discovery.ps1 -Target 192.168.1.30 -Action Dashboard' -ForegroundColor Gray
Write-Host ''
Write-Host '  Run non-interactively (uses vault creds):' -ForegroundColor White
Write-Host '    .\Setup-Proxmox-Discovery.ps1 -Target 192.168.1.30 -Action PushToWUG -NonInteractive' -ForegroundColor Gray
Write-Host ''
Write-Host '  View scheduled tasks:' -ForegroundColor White
Write-Host '    .\Register-DiscoveryScheduledTask.ps1 -Show' -ForegroundColor Gray
Write-Host ''
Write-Host '  Copy dashboards manually:' -ForegroundColor White
Write-Host '    .\Copy-WUGDashboardReports.ps1' -ForegroundColor Gray
Write-Host ''
Write-Host '  Re-run this wizard:' -ForegroundColor White
Write-Host '    .\Start-WUGDiscoverySetup.ps1' -ForegroundColor Gray
Write-Host ''
Write-Host '  =================================================================' -ForegroundColor Cyan
Write-Host ''
# endregion

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBUaszMwzsyn9IU
# HNzaCSk2TUScu+5+oqsrbWBDqjMxsqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBC
# GYzEx+g5DIvFLifGTufNadrUKn74JWoh6vP6AB1QSjANBgkqhkiG9w0BAQEFAASC
# AgDSv4NLx3swyUarN9AyuKbm7L7ry2LJz37UIWGuMYHDKoYqk1jXrCziKGo/3OnU
# PaZKGgNXPgV9j6cvUB9S0ls3gSnb+hAtm4O/ZcgREzeO45nzFR0bKI4ygIM55h7Y
# Tm/vsu0WPSr8dDAiePsU3n9GVKnWZPMVQPkff7DyeT775tXHxm/snxwUL8tHj9s9
# MGVBIOy5rVzZ/kwji4yVktDPAV6nvksJCsFqAN8jH7GPsrQvaZIZNbAYUJ3iQaO1
# xDO4PNqa+Zo+rYbwob7GS4yHBHtkDFg/gla9E3zAsTDbG7VX36yOe/Yu7ngjXIbv
# CYx2LPY3wSUi+LxZM9EcdXx76wkQhwivN2LWzVlL1pe+sEb5OT3L6DDE/5YCwNrN
# sS+ybJ5vFw2285qWMYYfBggSO9YnrxZyrzsDd9CS7mSe/HUsCCc00qLvVaqZBzni
# NUVxfBOa6UAshs8MSGJS6LVx6EUfW8MP4jxnmnc0l6BGZNUNggN57X5x+ZLv3JLQ
# YP15keRwSSVeNWDvaJvd5fvkCwxSgjHunDzEf2kKbpiSHkEZzSqjnj4WcbqxhklW
# 2kWhh9kAnVp/8H+1IgDl0xUpQJNLw0w4dGgp9/M8iRTvimfS2yZIjpcp4eFask2a
# q4lT4kGYiAV8n8aYCl/0V0WPskCWOGyTAn5r5R9Sz8oIYqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMDExMjQ2NTRaMC8GCSqGSIb3DQEJBDEiBCAW4Qm8yVqt
# 2LSS+MC2ijRufofgylYUlsYfYx0BgDJyVjANBgkqhkiG9w0BAQEFAASCAgAwnbQu
# aYwr4GellsAmRC85Qm8BIXGcRFMr2aJGxn4uGBxRnh3Ll5ybVrSE4KVnB1WGlSiz
# qSxCUGaQ6MP1EQXoaBM869cBZ/j6WRlAjGnKmQGs+4exdKYnAv0XiUIlJkKlkXOs
# xLD5XcFoRfd26MW5e0elx3QdiFj2IeWtyaR6QDsfBaI8tJ95PUVhX6WZpjvbO3ia
# o6NTLNQRqMyylWd27S/4/KCkvi8hfPNXpytubC45ln79Xf/VNyf4FaikLV4S9ogQ
# pEn4LK8Mx6RsZrfzCzAz6PeSB+MA7IXpZLR9OHTObOv1LzD5VlE484bhMVj71exJ
# DJAa2BTowOrJYtxn1eje+wqJgr0wxuEL8UzYnoMX7PnaQ44DTf/2EDGEYpfUrqGd
# AdefocInZPmXv0tepmjMeqe3tXfPz7JBA758V95WcKwp6TVu/kaIAIxRJMYoVq4S
# uXmD8qqjsYhfNMKNpGc17ZtDEwiQJEUUzvapckH8XJDBOCGOIMz5C0YFSIiwohoB
# xe524D1oSgWuAxWtSly2Ah6Yu9QpfdByHbajFNvnBSfU9EyzrVs1vr1ftMUzUvIV
# hAYdDFFYLIjfEOAff5ClqOr7OZuzvxv2NqSOXJPVWrvS9iKyFli18PQuJ/ZKG084
# UFzum5m+kBHs0IuRAc1hSuvfHuRexJu14TcRuA==
# SIG # End signature block
