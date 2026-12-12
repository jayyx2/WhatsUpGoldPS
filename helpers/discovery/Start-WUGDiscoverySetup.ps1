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

    Provider options are carried through discovery tests and both direct and
    elevated task registration. Strict pushes collect existing WUG credential
    IDs and provider-specific confirmations; they do not create or rotate them.
    OCI tests and schedules use PowerShell 7 and remain reporting-only.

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
        Notes       = 'Uses the local read-only Network API key. WUG push stores that key in REST monitor templates and requires explicit acknowledgement.'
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
            @{ Key = '1'; Label = 'API Key (reporting only)'; Value = 'ApiKey'; CredType = 'BearerToken' }
            @{ Key = '2'; Label = 'bal:password (required for WUG push)'; Value = 'Password'; CredType = 'PSCredential' }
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
        TargetLabel = 'Host(s) serving TLS - IP or FQDN (comma-separated, or @wug for WUG devices)'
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
        TargetLabel = 'Configuration source host(s) - IP or FQDN (comma-separated)'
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

function Read-WizardPositiveInteger {
    param([string]$Prompt, [int]$Default = 0, [int]$Maximum = [int]::MaxValue)
    while ($true) {
        $value = Read-Host -Prompt $Prompt
        if ([string]::IsNullOrWhiteSpace($value) -and $Default -gt 0) { return $Default }
        $number = 0
        if ([int]::TryParse($value, [ref]$number) -and $number -gt 0 -and $number -le $Maximum) { return $number }
        Write-Warning "Enter an integer between 1 and $Maximum."
    }
}

function New-WizardScheduleArguments {
    param([string]$Provider, [hashtable]$Config, [string]$Action)
    $args = @{ Mode = 'Provider'; Provider = $Provider; Action = $Action }
    if ($Provider -eq 'Azure') {
        if ($Config.Credential -isnot [PSCredential] -or $Config.Credential.UserName -notmatch '^[^|]+\|') {
            throw 'Azure tenant ID could not be resolved from the service principal credential.'
        }
        $args.Target = @(($Config.Credential.UserName -split '\|', 2)[0])
        if ($Config.Target) { $args.AzureSubscriptionFilter = $Config.Target }
    }
    elseif ($Config.Target) {
        $args.Target = @($Config.Target -split ',' | ForEach-Object { $_.Trim() })
    }
    if ($Config.AuthMethod) { $args.AuthMethod = $Config.AuthMethod }
    if ($Config.SnmpProfile) { $args.SnmpProfile = $Config.SnmpProfile }
    if ($Config.ApiPort) { $args.ApiPort = $Config.ApiPort }
    foreach ($entry in $Config.ScheduleOptions.GetEnumerator()) { $args[$entry.Key] = $entry.Value }

    if ($Action -notin @('PushToWUG', 'DashboardAndPush', 'ReconcileHealth')) { return $args }
    if ($Provider -eq 'OCI') { throw 'OCI WUG push is unavailable; select a reporting action.' }
    if ($Provider -eq 'UniFi') {
        Write-Warning 'UniFi WUG monitor definitions store the API key in the monitor library.'
        $ack = Read-Host -Prompt '  Allow UniFi API-key storage in WUG monitor library? [Y/N, default: N]'
        if ($ack -notmatch '^[Yy]$') { throw 'UniFi push was not approved; no task was registered.' }
        $args.AllowApiKeyInMonitorLibrary = $true
    }
    if ($Provider -in @('Azure', 'GCP', 'Proxmox', 'LoadMaster')) {
        $connection = Resolve-DiscoveryCredential -Name 'WUG.Server' -CredType WUGServer -NonInteractive
        if ($connection -isnot [hashtable] -or -not $connection.Server -or $connection.Credential -isnot [PSCredential]) {
            throw 'Strict push requires WUG.Server in the selected vault; configure it before scheduling.'
        }
        if ($Provider -eq 'Azure') {
            $guidPattern = '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$'
            if ($args.Target[0] -notmatch $guidPattern -or $Config.Target -notmatch $guidPattern) {
                throw 'Azure push requires one explicit tenant and subscription GUID; configure a subscription ID rather than a name or all.'
            }
            $confirmed = Read-Host -Prompt '  Confirm complete Azure subscription visibility for this service principal? [Y/N, default: N]'
            if ($confirmed -notmatch '^[Yy]$') { throw 'Azure subscription visibility was not confirmed; no task was registered.' }
            $args.AzureConfirmSubscriptionVisibility = $true
        }
        if ($Provider -eq 'Proxmox') {
            if (@($args.Target).Count -ne 1 -or $Config.AuthMethod -ne 'Token') {
                throw 'Proxmox push requires one explicit target and Token authentication.'
            }
            if (-not $args.ProxmoxPinnedCertificateSha256) {
                $pin = Read-Host -Prompt '  Proxmox certificate SHA-256 pin (64 hexadecimal characters, required for push)'
                if ($pin -notmatch '^[0-9a-fA-F]{64}$') { throw 'Invalid Proxmox certificate pin; no task was registered.' }
                $args.ProxmoxPinnedCertificateSha256 = $pin.ToUpperInvariant()
            }
        }
        if ($Provider -eq 'LoadMaster' -and $Config.AuthMethod -ne 'Password') {
            throw 'LoadMaster push requires Password authentication; API keys are reporting-only.'
        }
        $credentialIds = [System.Collections.Generic.List[int]]::new()
        $credentialTargets = if ($Provider -eq 'LoadMaster') { @($args.Target) } else { @($Provider) }
        foreach ($target in $credentialTargets) {
            $kind = if ($Provider -in @('Azure', 'GCP')) { 'OAuth2' } else { 'REST' }
            $credentialIds.Add((Read-WizardPositiveInteger -Prompt "  Existing WUG $kind credential ID for $target (must match the vaulted provider credential)"))
        }
        $args.WUGRestCredentialId = @($credentialIds.ToArray())
    }
    return $args
}

function Invoke-WizardCoreTest {
    param([string]$Script, [hashtable]$Arguments, [string]$VaultScope)
    $core = Get-Command -Name 'pwsh.exe' -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $wrapper = Join-Path $scriptDir 'Invoke-DiscoveryTask.ps1'
    if (-not (Test-Path -LiteralPath $wrapper)) { throw "Discovery test wrapper not found: $wrapper" }
    $parts = [System.Collections.Generic.List[string]]::new()
    foreach ($entry in $Arguments.GetEnumerator()) {
        $json = ConvertTo-Json -InputObject $entry.Value -Depth 8 -Compress
        $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
        $parts.Add("$($entry.Key):json64=$encoded")
    }
    & $core.Source -NoProfile -File $wrapper -Script $Script -ScriptArgs ($parts -join ';') `
        -VaultScope $VaultScope -LogDir (Join-Path $Arguments.OutputPath 'logs') -TaskName 'WizardTest-OCI'
    if ($LASTEXITCODE -ne 0) { throw "OCI discovery test failed in PowerShell Core with exit code $LASTEXITCODE." }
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
    $certificatesUseWUGDevices = $false
    $driftWUGGroup = $null
    if ($def.TargetLabel) {
        $prompt = "  $($def.TargetLabel)"
        if ($provKey -eq 'ConfigDrift') { $prompt += ' (or @wug:group name)' }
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

        if ($provKey -eq 'Certificates' -and $targetValue -eq '@wug') {
            $certificatesUseWUGDevices = $true
            $targetValue = $null
        }
        if ($provKey -eq 'ConfigDrift' -and $targetValue -match '^@wug:(.*)$') {
            $driftWUGGroup = $Matches[1].Trim()
            if (-not $driftWUGGroup) { Write-Warning 'ConfigDrift WUG group name must not be empty.'; continue }
            $targetValue = $null
        }
        if ([string]::IsNullOrWhiteSpace($targetValue) -and -not $certificatesUseWUGDevices -and -not $driftWUGGroup -and $provKey -notin @('Azure', 'OCI')) {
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
    $linuxSshName = $null
    if ($provKey -eq 'Linux') {
        $linuxSshName = Read-Host -Prompt '  Linux SSH vault entry [default: Linux.Ssh]'
        if ([string]::IsNullOrWhiteSpace($linuxSshName)) { $linuxSshName = 'Linux.Ssh' }
        if ($linuxSshName -notmatch '^[\w\-\.]+$') {
            Write-Warning 'Invalid Linux SSH vault entry name; skipping Linux.'
            continue
        }
    }
    $driftSshName = $null
    if ($provKey -eq 'ConfigDrift') {
        $driftSshName = Read-Host -Prompt '  ConfigDrift SSH vault entry [default: ConfigDrift.Ssh]'
        if ([string]::IsNullOrWhiteSpace($driftSshName)) { $driftSshName = 'ConfigDrift.Ssh' }
        if ($driftSshName -notmatch '^[\w\-\.]+$') {
            Write-Warning 'Invalid ConfigDrift SSH vault entry name; skipping ConfigDrift.'
            continue
        }
    }

    # --- API port ---
    $apiPort = $def.ApiPort
    if ($apiPort) {
        $apiPort = Read-WizardPositiveInteger -Prompt "  API port [default: $apiPort]" -Default $apiPort -Maximum 65535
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
        if ($linuxSshName) { $vaultName = $linuxSshName }
        if ($driftSshName) { $vaultName = $driftSshName }
        if (-not $vaultName) {
            # Dynamic vault name based on first target
            $firstTarget = if ($targetValue -match ',') { ($targetValue -split ',')[0].Trim() } else { $targetValue }
            if ($provKey -eq 'Fortinet') {
                $vaultName = "FortiGate.$firstTarget"
            }
            elseif ($provKey -eq 'LoadMaster' -and $authMethod -eq 'ApiKey') {
                $vaultName = "LoadMaster.$firstTarget.ApiKey"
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
        $vaultNames = @($vaultName)
        if ($provKey -eq 'LoadMaster') {
            $suffix = if ($authMethod -eq 'ApiKey') { 'ApiKey' } else { 'Credential' }
            $vaultNames = @($targetValue -split ',' | ForEach-Object { "LoadMaster.$($_.Trim()).$suffix" })
        }
        $credentialFailed = $false
        foreach ($name in $vaultNames) {
            try {
                $credResolved = Resolve-DiscoveryCredential -Name $name -CredType $credType -ProviderLabel $provKey
                if (-not $credResolved) { throw 'Credential not provided.' }
            }
            catch {
                Write-Warning "Error resolving credential for ${provKey}: $_"
                $credentialFailed = $true
                break
            }
        }
        if ($credentialFailed) { Write-WizardNote "Skipping $provKey."; continue }
        Write-Host ''
    }

    $setupOptions = @{}
    $scheduleOptions = @{}
    try {
        if ($provKey -in @('AWS', 'Azure')) {
            $includeCost = Read-Host -Prompt "  Include $provKey cost and quota reporting? [Y/N, default: N]"
            if ($includeCost -match '^[Yy]$') {
                $setupOptions.IncludeCostAndQuota = $true
                $scheduleOptions["${provKey}IncludeCostAndQuota"] = $true
                $costPath = Read-Host -Prompt '  Cost report path [blank uses the helper default]'
                if (-not [string]::IsNullOrWhiteSpace($costPath)) {
                    $setupOptions.CostReportPath = $costPath
                    $scheduleOptions["${provKey}CostReportPath"] = $costPath
                }
                $rates = @{}
                foreach ($key in @('DiskGBMonth', 'PublicIPMonth', 'LoadBalancerMonth')) {
                    do {
                        $rateInput = Read-Host -Prompt "  $provKey $key unit price (nonnegative; blank omits estimate)"
                        $rate = 0.0
                        $validRate = [string]::IsNullOrWhiteSpace($rateInput) -or
                            ([double]::TryParse($rateInput, [ref]$rate) -and -not [double]::IsNaN($rate) -and
                                -not [double]::IsInfinity($rate) -and $rate -ge 0)
                        if (-not $validRate) { Write-Warning 'Enter a finite nonnegative number.' }
                    } while (-not $validRate)
                    if (-not [string]::IsNullOrWhiteSpace($rateInput)) { $rates[$key] = $rate }
                }
                if ($rates.Count) {
                    $setupOptions.UnitPrice = $rates
                    $scheduleOptions["${provKey}UnitPrice"] = $rates
                }
                if ($provKey -eq 'Azure') {
                    $locations = Read-Host -Prompt '  Azure quota locations (comma-separated; blank uses eastus)'
                    $quotaLocations = @($locations -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                    if ($quotaLocations.Count) {
                        $setupOptions.QuotaLocation = $quotaLocations
                        $scheduleOptions.AzureQuotaLocation = $quotaLocations
                    }
                }
            }
            if ($provKey -eq 'Azure') {
                do {
                    $timespan = Read-Host -Prompt '  Azure metrics timespan (PT1H, PT6H, PT12H, P1D, P7D; blank uses P1D)'
                    if ($timespan -and $timespan -notin @('PT1H', 'PT6H', 'PT12H', 'P1D', 'P7D')) { Write-Warning 'Select a supported metrics timespan.' }
                } while ($timespan -and $timespan -notin @('PT1H', 'PT6H', 'PT12H', 'P1D', 'P7D'))
                if ($timespan) {
                    $setupOptions.MetricsTimespan = $timespan
                    $scheduleOptions.AzureMetricsTimespan = $timespan
                }
                do {
                    $maxInput = Read-Host -Prompt '  Azure performance monitors per device (0 for unlimited; blank uses 10)'
                    $maxCount = 0
                    $validMax = [string]::IsNullOrWhiteSpace($maxInput) -or
                        ([int]::TryParse($maxInput, [ref]$maxCount) -and $maxCount -ge 0)
                    if (-not $validMax) { Write-Warning 'Enter a nonnegative integer.' }
                } while (-not $validMax)
                if (-not [string]::IsNullOrWhiteSpace($maxInput)) {
                    $setupOptions.MaxPerformanceMonitorsPerDevice = $maxCount
                    $scheduleOptions.AzureMaxPerformanceMonitorsPerDevice = $maxCount
                }
            }
        }
        elseif ($provKey -eq 'Certificates') {
            if ($certificatesUseWUGDevices) {
                $setupOptions.UseWUGDevices = $true
                $scheduleOptions.CertificatesUseWUGDevices = $true
            }
            do {
                $portInput = Read-Host -Prompt '  Certificate ports (comma-separated; blank uses 443,8443)'
                $ports = [System.Collections.Generic.List[int]]::new()
                $validPorts = $true
                if (-not [string]::IsNullOrWhiteSpace($portInput)) {
                    foreach ($part in ($portInput -split ',')) {
                        $port = 0
                        if (-not [int]::TryParse($part.Trim(), [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
                            $validPorts = $false
                            break
                        }
                        $ports.Add($port)
                    }
                }
                if (-not $validPorts) { Write-Warning 'Enter valid ports between 1 and 65535.' }
            } while (-not $validPorts)
            if ($ports.Count) {
                $setupOptions.Ports = @($ports.ToArray())
                $scheduleOptions.CertificatesPorts = @($ports.ToArray())
            }
            foreach ($entry in @(@('ConnectTimeoutMs', 500, 60000), @('WarningDays', 1, 3650),
                @('CriticalDays', 1, 3650), @('AlertDays', 1, 3650))) {
                do {
                    $value = Read-Host -Prompt "  Certificate $($entry[0]) [$($entry[1])-$($entry[2]); blank uses helper default]"
                    $number = 0
                    $valid = [string]::IsNullOrWhiteSpace($value) -or
                        ([int]::TryParse($value, [ref]$number) -and $number -ge $entry[1] -and $number -le $entry[2])
                    if (-not $valid) { Write-Warning "Enter an integer between $($entry[1]) and $($entry[2])." }
                } while (-not $valid)
                if (-not [string]::IsNullOrWhiteSpace($value)) {
                    $setupOptions[$entry[0]] = $number
                    $scheduleOptions["Certificates$($entry[0])"] = $number
                }
            }
        }
        elseif ($provKey -eq 'NetworkNeighbors') {
            $supported = @('BGP', 'EIGRP', 'CDP', 'LLDP')
            do {
                $inputProtocols = Read-Host -Prompt '  Neighbor protocols (BGP,EIGRP,CDP,LLDP; blank uses all)'
                $protocols = @($inputProtocols -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                $invalid = @($protocols | Where-Object { $_ -notin $supported })
                if ($invalid.Count) { Write-Warning 'Select only BGP, EIGRP, CDP and LLDP.' }
            } while ($invalid.Count)
            if ($protocols.Count) {
                $setupOptions.Protocols = $protocols
                $scheduleOptions.NetworkNeighborsProtocols = $protocols
            }
            $snmpPort = Read-WizardPositiveInteger -Prompt '  Neighbor SNMP port [default: 161]' -Default 161 -Maximum 65535
            $setupOptions.SnmpPort = $snmpPort
            $scheduleOptions.NetworkNeighborsSnmpPort = $snmpPort
            $ssh = Read-Host -Prompt '  Include SSH-assisted neighbor discovery? [Y/N, default: N]'
            if ($ssh -match '^[Yy]$') {
                $sshName = Read-Host -Prompt '  Neighbor SSH vault entry [default: Cisco.Ssh]'
                if ([string]::IsNullOrWhiteSpace($sshName)) { $sshName = 'Cisco.Ssh' }
                if ($sshName -notmatch '^[\w\-\.]+$') { throw 'Invalid SSH vault entry name.' }
                $sshCredential = Resolve-DiscoveryCredential -Name $sshName -CredType PSCredential -ProviderLabel 'Network Neighbors SSH'
                if (-not $sshCredential) { throw 'No neighbor SSH credential was provided.' }
                $setupOptions.UseSsh = $true
                $setupOptions.SshCredentialName = $sshName
                $scheduleOptions.NetworkNeighborsUseSsh = $true
                $scheduleOptions.NetworkNeighborsSshCredentialName = $sshName
            }
        }
        elseif ($provKey -eq 'Redfish') {
            $shallow = Read-Host -Prompt '  Skip the full Redfish walk? [Y/N, default: N]'
            if ($shallow -match '^[Yy]$') {
                $setupOptions.NoDeepWalk = $true
                $scheduleOptions.RedfishNoDeepWalk = $true
            }
            $maxResources = Read-WizardPositiveInteger -Prompt '  Maximum Redfish walk resources [default: 400]' -Default 400
            $setupOptions.WalkMaxResources = $maxResources
            $scheduleOptions.RedfishWalkMaxResources = $maxResources
        }
        elseif ($provKey -eq 'Linux') {
            $setupOptions.SshCredentialName = $linuxSshName
            $scheduleOptions.LinuxSshCredentialName = $linuxSshName
            foreach ($entry in @(@('SshPort', 22, 1, 65535), @('TimeoutSeconds', 60, 5, 600),
                @('DiskWarnPercent', 85, 1, 100), @('DiskFailPercent', 95, 1, 100),
                @('PatchWarnDays', 30, 1, 3650), @('PatchFailDays', 90, 1, 3650))) {
                do {
                    $value = Read-Host -Prompt "  Linux $($entry[0]) [$($entry[2])-$($entry[3]); default: $($entry[1])]"
                    $number = $entry[1]
                    $valid = [string]::IsNullOrWhiteSpace($value) -or
                        ([int]::TryParse($value, [ref]$number) -and $number -ge $entry[2] -and $number -le $entry[3])
                    if (-not $valid) { Write-Warning "Enter an integer between $($entry[2]) and $($entry[3])." }
                } while (-not $valid)
                $setupOptions[$entry[0]] = $number
                $scheduleOptions["Linux$($entry[0])"] = $number
            }
            do {
                $portInput = Read-Host -Prompt '  Allowed listening ports (comma-separated; blank uses helper defaults)'
                $ports = [System.Collections.Generic.List[int]]::new()
                $validPorts = $true
                foreach ($part in @($portInput -split ',' | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) {
                    $port = 0
                    if (-not [int]::TryParse($part.Trim(), [ref]$port) -or $port -lt 1 -or $port -gt 65535) {
                        $validPorts = $false
                        break
                    }
                    $ports.Add($port)
                }
                if (-not $validPorts) { Write-Warning 'Enter valid ports between 1 and 65535.' }
            } while (-not $validPorts)
            if ($ports.Count) {
                $setupOptions.AllowedPort = @($ports.ToArray())
                $scheduleOptions.LinuxAllowedPort = @($ports.ToArray())
            }
        }
        elseif ($provKey -in @('MSCluster', 'MSSQL', 'WindowsAttributes', 'WindowsDiskIO')) {
            if ($provKey -eq 'MSCluster') {
                $includeCounters = Read-Host -Prompt '  Include cluster performance counters? [Y/N, default: N]'
                if ($includeCounters -match '^[Yy]$') {
                    $setupOptions.IncludeClusterPerformanceCounters = $true
                    $scheduleOptions.MSClusterIncludeClusterPerformanceCounters = $true
                    $classes = Read-Host -Prompt '  Counter class wildcard patterns (comma-separated; blank for all)'
                    $values = @($classes -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                    if ($values.Count) {
                        $setupOptions.CounterClass = $values
                        $scheduleOptions.MSClusterCounterClass = $values
                    }
                    do {
                        $limitInput = Read-Host -Prompt '  Maximum performance monitors per node [0-5000; blank uses default]'
                        $limit = 0
                        $validLimit = [string]::IsNullOrWhiteSpace($limitInput) -or
                            ([int]::TryParse($limitInput, [ref]$limit) -and $limit -ge 0 -and $limit -le 5000)
                        if (-not $validLimit) { Write-Warning 'Enter an integer between 0 and 5000.' }
                    } while (-not $validLimit)
                    if (-not [string]::IsNullOrWhiteSpace($limitInput)) {
                        $setupOptions.MaxPerfMonitorsPerNode = $limit
                        $scheduleOptions.MSClusterMaxPerfMonitorsPerNode = $limit
                    }
                }
            }
            if ($provKey -eq 'WindowsDiskIO') {
                do {
                    $diskType = Read-Host -Prompt '  Disk type (Logical or Physical; blank uses helper default)'
                    if ($diskType -and $diskType -notin @('Logical', 'Physical')) { Write-Warning 'Select Logical or Physical.' }
                } while ($diskType -and $diskType -notin @('Logical', 'Physical'))
                if ($diskType) {
                    $setupOptions.DiskType = $diskType
                    $scheduleOptions.WindowsDiskIODiskType = $diskType
                }
            }
            $fields = switch ($provKey) {
                'MSSQL' { @('ExcludeDatabase', 'ExcludeInstance', 'IncludeCounter', 'IncludeInstanceCounter') }
                'WindowsAttributes' { @('IncludeAttribute') }
                'WindowsDiskIO' { @('IncludeCounter', 'ExcludeInstance') }
                default { @() }
            }
            $setupCommand = Get-Command -Name (Join-Path $scriptDir $def.Script) -ErrorAction Stop
            foreach ($field in $fields) {
                $allowed = @($setupCommand.Parameters[$field].Attributes |
                    Where-Object { $_ -is [System.Management.Automation.ValidateSetAttribute] } |
                    ForEach-Object { $_.ValidValues })
                do {
                    $inputText = Read-Host -Prompt "  $provKey $field (comma-separated; blank uses helper defaults)"
                    $values = @($inputText -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                    $invalid = if ($allowed.Count) { @($values | Where-Object { $_ -notin $allowed }) } else { @() }
                    if ($invalid.Count) { Write-Warning "Invalid values: $($invalid -join ', '). Valid values: $($allowed -join ', ')" }
                } while ($invalid.Count)
                if ($values.Count) {
                    $setupOptions[$field] = $values
                    $scheduleOptions["$provKey$field"] = $values
                }
            }
        }
        elseif ($provKey -eq 'UniFi') {
            $include = Read-Host -Prompt '  Include UniFi Protect discovery? [Y/N, default: N]'
            if ($include -match '^[Yy]$') {
                $setupOptions.IncludeProtect = $true
                $scheduleOptions.IncludeProtect = $true
                $separate = Read-Host -Prompt '  Use a separate UniFi Protect API key? [Y/N, default: N]'
                if ($separate -match '^[Yy]$') {
                    $protect = Resolve-DiscoveryCredential -Name "UniFi.$targetValue.Protect.Token" -CredType BearerToken -ProviderLabel 'UniFi Protect'
                    if (-not $protect) { throw 'No UniFi Protect API key was provided.' }
                    $setupOptions.UseSeparateProtectKey = $true
                    $scheduleOptions.UseSeparateProtectKey = $true
                    $protect = $null
                }
            }
            $limit = Read-WizardPositiveInteger -Prompt '  UniFi maximum devices per site [default: 100]' -Default 100
            $setupOptions.MaxDevicesPerSite = $limit
            $scheduleOptions.UniFiMaxDevicesPerSite = $limit
        }
        elseif ($provKey -eq 'ConfigDrift') {
            if ($driftWUGGroup) {
                $setupOptions.FromWUGGroup = $driftWUGGroup
                $scheduleOptions.ConfigDriftFromWUGGroup = $driftWUGGroup
            }
            $setupOptions.SshCredentialName = $driftSshName
            $scheduleOptions.ConfigDriftSshCredentialName = $driftSshName
            $sshPort = Read-WizardPositiveInteger -Prompt '  ConfigDrift SSH port [default: 22]' -Default 22 -Maximum 65535
            $setupOptions.SshPort = $sshPort
            $scheduleOptions.ConfigDriftSshPort = $sshPort
            do {
                $timeoutInput = Read-Host -Prompt '  ConfigDrift SSH timeout seconds [5-600, default: 60]'
                $timeout = 60
                $validTimeout = [string]::IsNullOrWhiteSpace($timeoutInput) -or
                    ([int]::TryParse($timeoutInput, [ref]$timeout) -and $timeout -ge 5 -and $timeout -le 600)
                if (-not $validTimeout) { Write-Warning 'Enter a timeout between 5 and 600 seconds.' }
            } while (-not $validTimeout)
            $setupOptions.TimeoutSeconds = $timeout
            $scheduleOptions.ConfigDriftTimeoutSeconds = $timeout
            $ignorePatterns = [System.Collections.Generic.List[string]]::new()
            do {
                $pattern = Read-Host -Prompt '  ConfigDrift ignore regex (one per prompt, blank to finish)'
                if (-not [string]::IsNullOrWhiteSpace($pattern)) {
                    try { $null = [regex]::new($pattern); $ignorePatterns.Add($pattern) }
                    catch [System.ArgumentException] { Write-Warning "Invalid regex: $($_.Exception.Message)" }
                }
            } while (-not [string]::IsNullOrWhiteSpace($pattern))
            if ($ignorePatterns.Count) {
                $setupOptions.IgnorePattern = @($ignorePatterns.ToArray())
                $scheduleOptions.ConfigDriftIgnorePattern = @($ignorePatterns.ToArray())
            }
            Write-Warning 'Golden mode creates and approves a missing golden baseline on first use.'
            $golden = Read-Host -Prompt '  Use the golden baseline? [Y/N, default: N]'
            if ($golden -match '^[Yy]$') {
                $setupOptions.UseGolden = $true
                $scheduleOptions.ConfigDriftUseGolden = $true
            }
            $profiles = @('cisco-ios', 'cisco-nxos', 'cisco-asa', 'linux', 'generic')
            do {
                $profile = Read-Host -Prompt "  ConfigDrift profile ($($profiles -join ', ')) [default: cisco-ios]"
                if ([string]::IsNullOrWhiteSpace($profile)) { $profile = 'cisco-ios' }
                if ($profile -notin $profiles) { Write-Warning 'Select a supported ConfigDrift profile.' }
            } while ($profile -notin $profiles)
            $commands = [System.Collections.Generic.List[string]]::new()
            Write-WizardNote 'Enter collection commands one per prompt; quotes, commas and semicolons are preserved.'
            do {
                $command = Read-Host -Prompt '  ConfigDrift collection command (blank to finish)'
                if (-not [string]::IsNullOrWhiteSpace($command)) { $commands.Add($command) }
                elseif ($commands.Count -eq 0 -and $profile -in @('linux', 'generic')) {
                    Write-Warning "Profile '$profile' requires at least one collection command."
                    continue
                }
                else { break }
            } while ($true)
            do {
                $policyInput = Read-Host -Prompt '  ConfigDrift policy packs (cisco-hardening,cisco-snmp,linux-ssh; comma-separated, blank for none)'
                $policies = @($policyInput -split ',' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
                $invalid = @($policies | Where-Object { $_ -notin @('cisco-hardening', 'cisco-snmp', 'linux-ssh') })
                if ($invalid.Count) { Write-Warning 'Select supported ConfigDrift policy packs.' }
            } while ($invalid.Count)
            $store = Read-Host -Prompt '  ConfigDrift baseline store path (blank uses the helper default)'
            $setupOptions.Profile = $profile
            $scheduleOptions.ConfigDriftProfile = $profile
            if ($commands.Count) {
                $setupOptions.Command = @($commands.ToArray())
                $scheduleOptions.ConfigDriftCommand = @($commands.ToArray())
            }
            if ($policies.Count) {
                $setupOptions.PolicyPack = $policies
                $scheduleOptions.ConfigDriftPolicyPack = $policies
            }
            if (-not [string]::IsNullOrWhiteSpace($store)) {
                $setupOptions.StorePath = $store
                $scheduleOptions.ConfigDriftStorePath = $store
            }
        }
        elseif ($provKey -eq 'OCI') {
            $core = Get-Command -Name 'pwsh.exe' -CommandType Application -ErrorAction Stop | Select-Object -First 1
            $major = @(& $core.Source -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.Major')
            if ($LASTEXITCODE -ne 0 -or $major.Count -ne 1 -or [string]$major[0] -notmatch '^\d+$' -or [int]$major[0] -lt 7) {
                throw 'OCI requires PowerShell 7 or newer (pwsh.exe).'
            }
            Write-WizardNote 'OCI tests and scheduled tasks use PowerShell Core. WUG push is unavailable.'
            $region = Read-Host -Prompt '  OCI region or all subscribed regions [default: all]'
            if ([string]::IsNullOrWhiteSpace($region)) { $region = 'all' }
            if ($region -notmatch '^[A-Za-z0-9._-]+$') { throw 'Invalid OCI region.' }
            $setupOptions.Region = $region
            $scheduleOptions.OCIRegion = $region
            $scheduleOptions.UsePowerShellCore = $true
        }
        elseif ($provKey -eq 'Proxmox') {
            $pin = Read-Host -Prompt '  Proxmox certificate SHA-256 pin (64 hex characters; blank for unpinned reporting)'
            if (-not [string]::IsNullOrWhiteSpace($pin)) {
                if ($pin -notmatch '^[0-9a-fA-F]{64}$' -or $authMethod -ne 'Token') {
                    throw 'Pinned Proxmox discovery requires a valid SHA-256 pin and Token authentication.'
                }
                $setupOptions.PinnedCertificateSha256 = $pin.ToUpperInvariant()
                $scheduleOptions.ProxmoxPinnedCertificateSha256 = $pin.ToUpperInvariant()
            }
        }
        elseif ($provKey -eq 'Fortinet') {
            foreach ($name in @('RequiredVpnTunnels', 'RequiredHaMembers', 'RequiredLicenseStatuses')) {
                $values = Read-Host -Prompt "  Fortinet $name (comma-separated, blank for none)"
                if (-not [string]::IsNullOrWhiteSpace($values)) {
                    $setupOptions[$name] = @($values -split ',' | ForEach-Object { $_.Trim() })
                    $scheduleOptions[$name] = $setupOptions[$name]
                }
            }
        }
    }
    catch { Write-Warning "Skipping ${provKey}: $_"; continue }

    # Store config
    $providerConfigs[$provKey] = @{
        Target     = $targetValue
        AuthMethod = $authMethod
        ApiPort    = $apiPort
        CredType   = $credType
        Credential = $credResolved
        SnmpProfile = $snmpProfile
        Script     = Join-Path $scriptDir $def.Script
        SetupOptions = $setupOptions
        ScheduleOptions = $scheduleOptions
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
                    NonInteractive = $true
                }
                $snmpProviders = @('CUCM', 'CiscoWLC', 'NetworkNeighbors')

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
                foreach ($entry in $cfg.SetupOptions.GetEnumerator()) { $runArgs[$entry.Key] = $entry.Value }

                $testErrors = @()
                if ($cfg.ScheduleOptions.UsePowerShellCore) {
                    Invoke-WizardCoreTest -Script $cfg.Script -Arguments $runArgs -VaultScope $VaultScope
                }
                else { & $cfg.Script @runArgs -ErrorVariable testErrors }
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
        Write-Host '  [5] Export CSV' -ForegroundColor White
        Write-Host '  [6] Choose provider-specific actions' -ForegroundColor White
        Write-Host ''
        do {
            $actionChoice = Read-Host -Prompt '  Discovery action [1-6, default: 2]'
            if ($actionChoice -notin @('', '1', '2', '3', '4', '5', '6')) {
                Write-Warning 'Select an action from 1 to 6.'
            }
        } while ($actionChoice -notin @('', '1', '2', '3', '4', '5', '6'))
        $schedAction = switch ($actionChoice) {
            '1' { 'PushToWUG' }
            '3' { 'DashboardAndPush' }
            '4' { 'ExportJSON' }
            '5' { 'ExportCSV' }
            '6' { 'ProviderSpecific' }
            default { 'Dashboard' }
        }

        # Choose frequency
        Write-Host ''
        Write-Host '  How often should discovery run?' -ForegroundColor Cyan
        Write-Host '  [1] Every hour' -ForegroundColor White
        Write-Host '  [2] Every 2 hours' -ForegroundColor White
        Write-Host '  [3] Every 4 hours' -ForegroundColor White
        Write-Host '  [4] Daily at a set time' -ForegroundColor White
        Write-Host '  [5] Once at a set time' -ForegroundColor White
        Write-Host ''
        $freqChoice = Read-Host -Prompt '  Choice [1-5, default: 2]'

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
            '5' {
                $schedTrigger = 'Once'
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
            $registrationPlans = [ordered]@{}
            :providerRegistration foreach ($provKey in $providerConfigs.Keys) {
                $cfg = $providerConfigs[$provKey]
                $providerAction = $schedAction
                $approveTemporaryCredentialTest = $false
                $approveWLCExport = $false
                if ($providerAction -eq 'ProviderSpecific') {
                    $availableActions = @(switch ($provKey) {
                        'Azure' { @('MetricsDashboard', 'TestCredential') }
                        'CiscoWLC' { @('ExportToWUG') }
                        'Linux' { @('Validate') }
                        'NvidiaSmi' { @('Validate') }
                        'LoadMaster' { @('PlanWUGDevices', 'MatchWUGDevices', 'ReconcileHealth') }
                        default { @() }
                    })
                    if (-not $availableActions.Count) {
                        Write-Warning "No supported provider-specific scheduled action for $provKey; skipping."
                        continue providerRegistration
                    }
                    Write-Host "  $provKey provider-specific actions:" -ForegroundColor Cyan
                    for ($i = 0; $i -lt $availableActions.Count; $i++) {
                        Write-Host "    [$($i + 1)] $($availableActions[$i])"
                    }
                    $choice = Read-Host -Prompt "  $provKey action number (blank skips)"
                    $number = 0
                    if (-not [int]::TryParse($choice, [ref]$number) -or $number -lt 1 -or $number -gt $availableActions.Count) {
                        if ($choice) { Write-Warning "Invalid $provKey action; skipping." }
                        continue providerRegistration
                    }
                    $providerAction = $availableActions[$number - 1]
                    if ($providerAction -eq 'ReconcileHealth') {
                        Write-Warning 'LoadMaster health reconciliation changes existing managed WUG assignments.'
                        $approval = Read-Host -Prompt '  Approve recurring LoadMaster health reconciliation? [Y/N, default: N]'
                        if ($approval -notmatch '^[Yy]$') { Write-Warning 'Reconciliation was not approved; skipping.'; continue providerRegistration }
                    }
                    if ($providerAction -eq 'TestCredential') {
                        Write-Warning 'This task creates and deletes a temporary WUG credential each time it runs.'
                        $approval = Read-Host -Prompt '  Approve recurring Azure credential tests? [Y/N, default: N]'
                        if ($approval -notmatch '^[Yy]$') { Write-Warning 'Credential testing was not approved; skipping.'; continue providerRegistration }
                        $approveTemporaryCredentialTest = $true
                    }
                    if ($providerAction -eq 'ExportToWUG') {
                        Write-Warning 'This task creates or updates owned WUG devices from the controller inventory in the selected output directory.'
                        $approval = Read-Host -Prompt '  Approve recurring Cisco WLC export? [Y/N, default: N]'
                        if ($approval -notmatch '^[Yy]$') { Write-Warning 'WLC export was not approved; skipping.'; continue providerRegistration }
                        $approveWLCExport = $true
                    }
                }
                if ($provKey -eq 'OCI' -and $providerAction -in @('PushToWUG', 'DashboardAndPush')) {
                    Write-Warning 'OCI strict push is unavailable. Other providers can still use the selected push action.'
                    $ociAction = Read-Host -Prompt '  OCI schedule: [1] Dashboard, [2] Export JSON, [3] Skip [default: 1]'
                    switch ($ociAction) {
                        '2' { $providerAction = 'ExportJSON' }
                        '3' { Write-WizardNote 'Skipping OCI task registration.'; continue providerRegistration }
                        { $_ -in @('', '1') } { $providerAction = 'Dashboard' }
                        default { Write-Warning 'Invalid OCI action; skipping task registration.'; continue providerRegistration }
                    }
                }
                try {
                    if ($providerAction -in @('PushToWUG', 'DashboardAndPush', 'ReconcileHealth') -and
                        $cfg.ContainsKey('TestPassed') -and -not $cfg.TestPassed) {
                        throw 'Discovery testing failed; fix it before scheduling a push.'
                    }
                    $regArgs = New-WizardScheduleArguments -Provider $provKey -Config $cfg -Action $providerAction
                    if ($approveTemporaryCredentialTest) { $regArgs.ApproveTemporaryCredentialTest = $true }
                    if ($approveWLCExport) { $regArgs.ApproveWLCExport = $true }
                    $regArgs.TriggerType = $schedTrigger
                    if ($provKey -eq 'ConfigDrift' -and $schedTrigger -eq 'Once') {
                        $baselineAction = Read-Host -Prompt '  ConfigDrift baseline [1] unchanged, [2] update, [3] approve as golden (default: 1)'
                        if ($baselineAction -in @('2', '3')) {
                            Write-Warning 'This task changes baselines and can do so again if manually restarted.'
                            $approval = Read-Host -Prompt '  Approve this ConfigDrift baseline change? [Y/N, default: N]'
                            if ($approval -notmatch '^[Yy]$') { throw 'ConfigDrift baseline change was not approved.' }
                            if ($baselineAction -eq '2') { $regArgs.ConfigDriftUpdateBaseline = $true }
                            else { $regArgs.ConfigDriftApproveBaseline = $true }
                        }
                        elseif ($baselineAction -notin @('', '1')) { throw 'Invalid ConfigDrift baseline action.' }
                    }
                    $regArgs.OutputPath = $OutputPath
                    if ($VaultScope -eq 'LocalMachine') {
                        $regArgs.UseSystemVault = $true
                        $regArgs.SkipVaultPopulate = $true
                    }
                    if ($wugServer) { $regArgs.WUGServer = $wugServer }
                    if ($schedTrigger -eq 'Hourly') { $regArgs.RepeatIntervalMinutes = $schedInterval }
                    else { $regArgs.TimeOfDay = $schedTime }
                    $registrationPlans[$provKey] = $regArgs
                }
                catch { Write-Warning "No task prepared for ${provKey}: $_" }
            }
            if ($isAdmin) {
                foreach ($provKey in $registrationPlans.Keys) {
                    Write-Host ''
                    Write-Host "  Registering scheduled task for $provKey..." -ForegroundColor Cyan

                    try {
                        $regArgs = $registrationPlans[$provKey]
                        $registrationErrors = @()
                        & $regScript @regArgs -ErrorVariable registrationErrors
                        if ($registrationErrors.Count) { throw 'Task registration emitted errors; the task was not confirmed.' }
                        Write-Host "  $provKey - task registered." -ForegroundColor Green
                    }
                    catch {
                        Write-Host "  $provKey - failed to register task: $_" -ForegroundColor Red
                    }
                }
            }
            elseif ($registrationPlans.Count -gt 0) {
                Write-Host ''
                Write-Host '  Launching elevated prompt to register tasks...' -ForegroundColor Cyan

                $tempScript = Join-Path $env:TEMP "DiscoverySyncRegister_$([guid]::NewGuid().ToString('N')).ps1"
                $sl = [System.Collections.Generic.List[string]]::new()
                [void]$sl.Add('# Elevated scheduled task registration')
                [void]$sl.Add("`$ErrorActionPreference = 'Stop'")
                if ($VaultScope -eq 'CurrentUser') {
                    $currentUserSid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
                    [void]$sl.Add("`$expectedUserSid = '$currentUserSid'")
                    [void]$sl.Add('if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne $expectedUserSid) {')
                    [void]$sl.Add("    throw 'Elevated registration is running as a different user and cannot use the selected CurrentUser vault. Run the wizard as the intended account or use a LocalMachine vault.'")
                    [void]$sl.Add('}')
                }
                [void]$sl.Add("`$regScript = '$($regScript -replace "'","''")'")
                [void]$sl.Add('$failures = 0')
                [void]$sl.Add('')

                foreach ($provKey in $registrationPlans.Keys) {
                    $json = ConvertTo-Json -InputObject $registrationPlans[$provKey] -Depth 8 -Compress
                    $encoded = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
                    [void]$sl.Add("Write-Host '  Registering $provKey...' -ForegroundColor Cyan")
                    [void]$sl.Add('try {')
                    [void]$sl.Add("    `$decoded = ConvertFrom-Json -InputObject ([Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('$encoded'))) -ErrorAction Stop")
                    [void]$sl.Add('    $a = @{}')
                    [void]$sl.Add('    foreach ($property in $decoded.PSObject.Properties) { $a[$property.Name] = $property.Value }')
                    [void]$sl.Add('    foreach ($name in @("AWSUnitPrice", "AzureUnitPrice")) { if ($a[$name] -is [PSCustomObject]) { $rates = @{}; foreach ($property in $a[$name].PSObject.Properties) { $rates[$property.Name] = $property.Value }; $a[$name] = $rates } }')
                    [void]$sl.Add('    $registrationErrors = @()')
                    [void]$sl.Add('    & $regScript @a -ErrorVariable registrationErrors')
                    [void]$sl.Add("    if (`$registrationErrors.Count) { throw 'Task registration emitted errors.' }")
                    [void]$sl.Add("    Write-Host '  $provKey - task registered.' -ForegroundColor Green")
                    [void]$sl.Add('} catch {')
                    [void]$sl.Add('    $failures++')
                    [void]$sl.Add("    Write-Host `"  $provKey - FAILED: `$_`" -ForegroundColor Red")
                    [void]$sl.Add('}')
                    [void]$sl.Add('')
                }

                [void]$sl.Add('if ($failures) { exit 1 }')

                [IO.File]::WriteAllText($tempScript, ($sl -join "`r`n") + "`r`n", (New-Object Text.UTF8Encoding($true)))

                try {
                    $process = Start-Process -FilePath 'powershell.exe' -Verb RunAs -ArgumentList (
                        '-NoProfile -ExecutionPolicy Bypass -File "' + $tempScript + '"'
                    ) -Wait -PassThru
                    if ($process.ExitCode -ne 0) { throw "Elevated task registration failed with exit code $($process.ExitCode)." }
                    Write-Host '  Elevated registration complete.' -ForegroundColor Green
                }
                catch {
                    Write-Warning "Elevated task registration failed: $_"
                    if ($VaultScope -eq 'CurrentUser') {
                        Write-Warning 'The elevated process must use the same Windows account as the CurrentUser vault.'
                    }
                }
                finally {
                    Remove-Item -LiteralPath $tempScript -Force -ErrorAction Stop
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
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBCiaqUUmeQsDsW
# 64AIlj9f2MO6dupcywsS2T1Zi5i/RqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAQ
# hlESeEccCmPbl6Qdm42Vxo8MG6hqD+40mWgjG2qrUjANBgkqhkiG9w0BAQEFAASC
# AgDeN74jHjvuuHLseX+FipxJqHEO3USpzLoaJFR1ocptaJevfy80SIC0sp8amLY4
# xa27JZR/dGjKjYk8wBQFIVSFWiiWkJnSLQGjEnxL8pKZpd3T6fNBkN4SFFjRI8ge
# q3vBpG/7ve7FZ6cK2OvBcXk+j+FRJRlmxG/33wnf8LDc4EjvsB8lLzb5imMA7fNd
# Hjn8E1ejzzF+lpTXk1d5HvCWxX7noK0IdF+jvIE+1CotratY6FXe3PzVI8KheCMO
# Z7/at0QX1QMIFPfGEFuXu4Sw1CabXmjlb9I9O039Px6ja+ykPkcJO2PeAEGCwcNC
# UHcO5YM4SIQEhGKYiCNlQR/lWVG1G5fkuNZg4S12AuMVEh8mFSXRESSFbfX2sc+S
# Ml/+l1gr0ZmmgLRh9cPnjceui1GINx2YO4fXU+AmZos4YCYybTXPr8fe/7+yW/fM
# dwEHgkvJgcAFBPWCZ6Dh/0zM1q/OtoJiv9uiLBKrMx1kSQAnXlKBIkCOWKQx1rlR
# TvwyLJFjJbouqnOG3X6ZAGERBS0+1SRJhqlLF+EK8j7Nt6g5RRvR0JLn0zPQQR9L
# GKy/IH5WloSH+R+pyE52dzNRQrTdkTnWMee82CBmLjAhJstvPlXgVkbOsuqgc/fM
# 5fvh2ZoH+tr2dncOZg8fUchwkP8fDay7X+U7YXapnULpcqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTExNjUzMDBaMC8GCSqGSIb3DQEJBDEiBCDV2it6twEC
# UcSDLmHQvsjC4Ega+Cs7bSuZVjZZ407S4TANBgkqhkiG9w0BAQEFAASCAgCi3RE0
# t/QrqeY4j6CQu3JwNG85zThR1dN+r3TdJk8nAoFy6Fi+D9s2KXJqCzp4D4oxGoFn
# o1cgKkVx2qYKQYc61iS8WROD80qogqkP8DHKAy4fluGYcxS5y2Aa0ULwqb3Jm4iP
# 4GTHgYxBqh5k9Zl41jNuuAQzLFpUqxnBMXlWYyJncP1SZBso/iKNt0wyWVodEjkn
# 4wU//ATYdsckSDaZbm9OX3VtZNkucOoO+Qv188ePcjeoU5kb6nu8UVKFM+iJ7b4p
# tpsPheksCTP28sKQYTQT4+33ErdGwyRUYQFPg9dQviRQ3L2ve5eP1xNddYJnvB1c
# OuydEPBXdkkT3F3P/XTvZBPqBqDnstMv5BjONJ+YXKv6emz16eTAV7WzZiPtCxYC
# 0lxgo1E/pXmVWfa+KWHyr2c44k//hsF7W4OhbxxkWctk7g3B+UvpFR8SvmUwLSJo
# zPb5KT4MjKADhWnThi2aSxQ9QZ+wNrnb2TIdxYzgwhOEOBWBrcGEYnUpC40jlM2D
# 44e2/wMKp1INPWTeJTmVjpt//4D5iEEMVfq9c1xHzUAWOT6MMgHBUlkBDs06bWMb
# 4h5RMN4SxLBp/d/UW+cYPSk8yM5cyY8iYISXF/IEoVU5Xi2yPIM+RtQ2LNcTzTQ8
# Wf/oLF5e3c21PJEJKx3hAehQbPcqNt+locHOFg==
# SIG # End signature block
