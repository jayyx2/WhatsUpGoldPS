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

    if ($Action -notin @('PushToWUG', 'DashboardAndPush')) { return $args }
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
        if ($provKey -eq 'UniFi') {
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
            $registrationPlans = [ordered]@{}
            :providerRegistration foreach ($provKey in $providerConfigs.Keys) {
                $cfg = $providerConfigs[$provKey]
                $providerAction = $schedAction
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
                    if ($providerAction -in @('PushToWUG', 'DashboardAndPush') -and
                        $cfg.ContainsKey('TestPassed') -and -not $cfg.TestPassed) {
                        throw 'Discovery testing failed; fix it before scheduling a push.'
                    }
                    $regArgs = New-WizardScheduleArguments -Provider $provKey -Config $cfg -Action $providerAction
                    $regArgs.TriggerType = $schedTrigger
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
# MIImYwYJKoZIhvcNAQcCoIImVDCCJlACAQExCzAJBgUrDgMCGgUAMGkGCisGAQQB
# gjcCAQSgWzBZMDQGCisGAQQBgjcCAR4wJgIDAQAABBAfzDtgWUsITrck0sYpfvNR
# AgEAAgEAAgEAAgEAAgEAMCEwCQYFKw4DAhoFAAQUDMCqHn8/RW2xskoSUhFOb2OF
# M/mggh+aMIIFjTCCBHWgAwIBAgIQDpsYjvnQLefv21DiCEAYWjANBgkqhkiG9w0B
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
# gjcCARUwIwYJKoZIhvcNAQkEMRYEFJiQ28s9ziwvrX+S3dUu9bytN+5BMA0GCSqG
# SIb3DQEBAQUABIICAJvJvS9rGM8zgMnBiS3b0SN5fD2GtPbDBiijLquewHzTWRek
# xP4wW6jHdCAZk2lvsnh5+GOrb9yQ1SpPCv4C0q+uqCLlzOA9QTWx3P7FmJbZe+tE
# Krw2KbtFmEnZyb5JZrC7cErK3eIOr0m1SBVQwxwc2wJjVYZ/2Nbtk2/wyi9LDz5R
# tdOaOdhKBCGsZ8R82tWLZNDdlMhMaYvgj1/2oBWV7KDPC6LZuAAYS2lEA6kRhkOf
# FpIGvDX9yKUxilYSdW971zjm6TkBrexDUZzbvFvE6Y7t15f2QOCqWV2m8l+hWXtQ
# uI+469fOua3UVGJ6VgHMrzgq0c9/GxBKAlogf89AUSvLbmpwF+8aI/WwZVu0FSys
# 2koKPPy0+zIFaRo00u5J8KOfPCWo/7tCYatH8RTNRB6slyCMFo2fFH73WPQU4RHI
# IdeNcKQ37lVhbauQz9TZV5nWBWdbo0evnT53PuIk16UgTZNQOqjDMSmEgJsro8+o
# Rm8ZfVntY7QMUiJ4T4RUNrPe0kCpxfjJVZtbo+bLBmthGpjk1Htq9MGvgoHqxT1a
# RcviSXOU4DmNNU2X3/RchbO8/lDyXlQgOMiSqcJu9KjnV4p6pgfXgwl1KqFrgpMS
# u25DoWk2Rd2KaYuKdJqSDGMYZ7HtSvc8K8LZw9A744cPGzQydcanCAi5+mjToYID
# JjCCAyIGCSqGSIb3DQEJBjGCAxMwggMPAgEBMH0waTELMAkGA1UEBhMCVVMxFzAV
# BgNVBAoTDkRpZ2lDZXJ0LCBJbmMuMUEwPwYDVQQDEzhEaWdpQ2VydCBUcnVzdGVk
# IEc0IFRpbWVTdGFtcGluZyBSU0E0MDk2IFNIQTI1NiAyMDI1IENBMQIQCE/cM09+
# RU7bww+P+ZIYNTANBglghkgBZQMEAgEFAKBpMBgGCSqGSIb3DQEJAzELBgkqhkiG
# 9w0BBwEwHAYJKoZIhvcNAQkFMQ8XDTI2MTIwMjIyMzAwOFowLwYJKoZIhvcNAQkE
# MSIEIN8EXnWTvMWrhzhzqLqK05XU8OVw15auoqnqQO4IWOm6MA0GCSqGSIb3DQEB
# AQUABIICABEEqkykV50ETeNTddu9WkMfFf9vzjMso/ZZy9CSe+FF/xicX0cnMs1Z
# crM0P8cUCn24j17sQE4cjTizOYZnvk5Odv0TmaZW8KzjhD/UVmwOqKGFrwUeCtqC
# CKiaLbAMo/HQDWZTLfmfhY5X9TXituAVp8qLxJcgrf2i3FcYHd2r6FDaQS2VDWWc
# ZF5iVqq4ihUNliqoSUo2aErNYPocBHcHoaShSn83YhnLCyRA/483db6RX1jEqdW6
# NLBI2FiOpJziLndRdd8ZEypo29F8FDrFCxdm5AG3VU0xcPkbzt/X9zcjnX2yAtYL
# 8DVHOAdA+6ewz8j3fu1P+Gqg6fpZUjuh1a+pnw5tUcZOfk8CMzQe1fsJuRXA3e78
# YTCb+e5X85akm0KzIBGD4YMBQUVlwmjUnL21yk2X8JypJBX6g8SEXGFCLHsPB3yU
# 8eJdwHIC/mfMIMwqBg1GAjCJ9olcJBJxy5HX55j8RnJbDTkZAxf4jr1lRAZ1bK3o
# hhoq2JRaesWJUApo7lYKxUp8TIpEr+wV5C6w/MuDvJYlq1unfWa9v7lMSiVEd2zS
# QM3vBjV4Kui6InOwJN5pIS7pNzHl1BavQdlYs9d+M54/NlohPTq+Eb84/o6qGn80
# ODdOjFRI5tJWP5uoYNz2ckmsHSsyBbmjb3jqISxn25f6xtfkhzIg
# SIG # End signature block
