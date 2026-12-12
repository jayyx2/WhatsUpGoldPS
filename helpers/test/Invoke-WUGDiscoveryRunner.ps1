<#
.SYNOPSIS
    Master end-to-end discovery runner — orchestrates all discovery providers,
    generates real dashboards, and produces a monitor blueprint.

.DESCRIPTION
    Runs selected discovery providers against their configured targets. For each provider it:

      1. Loads credentials from the DPAPI vault (prompts if missing)
      2. Runs Invoke-Discovery to query the target API
      3. Exports the discovery plan (JSON + CSV)
      4. Generates the provider's HTML dashboard
      5. Records pass/fail results using the same test framework
         as Invoke-WUGHelperTest.ps1

    The combined results are written to a unified HTML report plus a
    master JSON plan containing discovered monitor definitions. It is
    reporting-only unless -PushToWUG is explicitly supplied. Runner push
    currently supports AWS, Bigleaf, Certificates, CiscoWLC, ConfigDrift, Linux,
    CUCM, Docker, F5, Fortinet, HyperV, LoadMaster, MSCluster, MSSQL, NetworkNeighbors,
    NvidiaSmi, Nutanix, Redfish, UniFi, VMware, WindowsAttributes and WindowsDiskIO.

    "Smart selective" mode: if you pass any -Run* parameter, only those
    providers execute. Otherwise all providers run.

.PARAMETER RunAWS
    Include AWS provider. Default: all run.
.PARAMETER RunAzure
    Include Azure provider. Default: all run.
.PARAMETER RunBigleaf
    Include Bigleaf SD-WAN provider. Default: all run.
.PARAMETER RunCiscoWLC
    Include Cisco WLC setup discovery.
.PARAMETER RunCUCM
    Include Cisco CUCM setup discovery.
.PARAMETER RunDocker
    Include Docker provider. Default: all run.
.PARAMETER RunF5
    Include F5 BIG-IP provider. Default: all run.
.PARAMETER RunFortinet
    Include Fortinet FortiGate provider. Default: all run.
.PARAMETER RunGCP
    Include Google Cloud Platform provider. Default: all run.
.PARAMETER RunHyperV
    Include Hyper-V provider. Default: all run.
.PARAMETER RunLoadMaster
    Include Kemp LoadMaster provider. Default: all run.
.PARAMETER RunMSSQL
    Include SQL Server setup discovery.
.PARAMETER RunNvidiaSmi
    Include NVIDIA GPU setup discovery.
.PARAMETER RunNutanix
    Include Nutanix AHV provider. Default: all run.
.PARAMETER RunOCI
    Include Oracle Cloud Infrastructure provider. Default: all run.
.PARAMETER RunProxmox
    Include Proxmox VE provider. Default: all run.
.PARAMETER RunVMware
    Include VMware vSphere provider. Default: all run.
.PARAMETER RunWindowsAttributes
    Include Windows Attributes provider (WMI hardware/OS info). Default: all run.
.PARAMETER RunWindowsDiskIO
    Include Windows Disk IO provider (WMI perf counters). Default: all run.
.PARAMETER OutputPath
    Directory for all output files (dashboards, plans, report).
    Defaults to $env:TEMP\DiscoveryRunner.
.PARAMETER SkipDashboard
    Skip HTML dashboard generation (plan + report only).
.PARAMETER NonInteractive
    Never prompt — skip providers whose vault credentials are missing.
.PARAMETER PushToWUG
    Opt in to WUG push for explicitly selected AWS, Bigleaf, Certificates, CiscoWLC,
    ConfigDrift, CUCM, Docker, F5, Fortinet, HyperV, Linux, MSCluster, MSSQL,
    NetworkNeighbors, NvidiaSmi, Nutanix, Redfish, UniFi, VMware, WindowsAttributes
    and/or WindowsDiskIO providers.
    Other providers are rejected rather than silently skipping their push.
.PARAMETER AllowApiKeyInMonitorLibrary
    Acknowledge that UniFi WUG monitor templates store an API key in custom headers.
.PARAMETER WUGServer
    Optional WUG server address for opt-in pushes.
.PARAMETER IncludeProtect
    Include UniFi Protect inventory when running UniFi discovery.
.PARAMETER UseSeparateProtectKey
    Resolve a separate UniFi Protect vault key. Requires -IncludeProtect.
.PARAMETER CertificatesTarget
    TLS endpoint targets for certificate discovery.
.PARAMETER AzureTarget
    Azure tenant ID for reporting.
.PARAMETER AWSRegion
    AWS regions to discover. Defaults to all enabled regions.
.PARAMETER AzureSubscriptionFilter
    Optional subscription ID or name; defaults to all visible subscriptions.
.PARAMETER AzureWUGRestCredentialId
    Existing WUG OAuth2 REST credential ID for an explicit strict Azure push.
.PARAMETER AzureConfirmSubscriptionVisibility
    Confirm that the selected service principal can see the complete selected subscription.
.PARAMETER ConfigDriftTarget
    Configuration drift targets.
.PARAMETER ConfigDriftProfile
    Configuration drift vendor profile.
.PARAMETER ConfigDriftCommand
    Collection commands, required for the linux and generic profiles.
.PARAMETER ConfigDriftPolicyPack
    Configuration drift policy packs.
.PARAMETER ConfigDriftStorePath
    Configuration drift baseline store directory.
.PARAMETER CiscoWLCTarget
    Cisco WLC targets. Required to run Cisco WLC setup discovery.
.PARAMETER CUCMTarget
    CUCM targets. Required to run CUCM setup discovery.
.PARAMETER DockerTarget
    Docker Engine targets. Required to run Docker setup discovery.
.PARAMETER DockerApiPort
    Docker Engine HTTP API port. Default: 2375.
.PARAMETER F5ApiPort
    F5 API port.
.PARAMETER FortinetApiPort
    FortiGate API port.
.PARAMETER LoadMasterApiPort
    LoadMaster API port.
.PARAMETER NutanixApiPort
    Nutanix API port.
.PARAMETER ProxmoxApiPort
    Proxmox API port.
.PARAMETER ProxmoxPinnedCertificateSha256
    Verified SHA-256 leaf certificate fingerprint for Proxmox token discovery.
.PARAMETER ProxmoxWUGRestCredentialId
    Existing WUG Basic REST credential containing the full Proxmox token as its password.
.PARAMETER RedfishApiPort
    Redfish API port.
.PARAMETER UniFiApiPort
    UniFi API port.
.PARAMETER VMwareApiPort
    VMware API port.
.PARAMETER F5Target
    F5 targets. Each device is scanned separately using its own vault credential.
.PARAMETER FortinetTarget
    FortiGate targets. Each device is scanned separately using its own vault token.
.PARAMETER GCPTarget
    GCP project IDs for reporting or opt-in WUG push.
.PARAMETER GCPWUGRestCredentialId
    Existing WUG OAuth2 REST credential ID for an explicit GCP runner push.
.PARAMETER HyperVTarget
    Hyper-V host for reporting or opt-in WUG push.
.PARAMETER LoadMasterTarget
    LoadMaster hosts for reporting. Runner pushes require exactly one host.
.PARAMETER LoadMasterAuthMethod
    LoadMaster reporting vault authentication: ApiKey (default) or Password.
.PARAMETER LoadMasterWUGRestCredentialId
    Existing WUG REST credential ID for an explicit password-authenticated LoadMaster push.
.PARAMETER NutanixTarget
    Nutanix host for direct reporting.
.PARAMETER OCITarget
    OCI tenancy OCID for reporting. OCI runner push is not supported.
.PARAMETER OCIRegion
    Optional OCI region override for runner reporting.
.PARAMETER ProxmoxTarget
    Proxmox host for native setup reporting.
.PARAMETER VMwareTarget
    VMware server for direct reporting.
.PARAMETER WindowsAttributesTarget
    Windows hosts to scan for inventory attributes; strict runner pushes require exact WUG address matches.
.PARAMETER WindowsDiskIOTarget
    Windows hosts to scan for disk performance counters; strict runner pushes require exact WUG address matches.
.PARAMETER RequiredVpnTunnels
    Fortinet VPN tunnels required to be active.
.PARAMETER RequiredHaMembers
    Fortinet HA member hostnames required to be present.
.PARAMETER RequiredLicenseStatuses
    Fortinet license paths and required status values.
.PARAMETER MSSQLTarget
    SQL Server targets. Required to run MSSQL setup discovery.
.PARAMETER NvidiaSmiTarget
    NVIDIA GPU host targets. Required to run NVIDIA setup discovery.
.PARAMETER LinuxTarget
    Linux host targets.
.PARAMETER MSClusterTarget
    Windows cluster seed targets.
.PARAMETER NetworkNeighborsTarget
    Network device targets.
.PARAMETER SnmpProfile
    Shared SNMP vault entry for Cisco WLC, CUCM and Network Neighbors.
.PARAMETER RedfishTarget
    Redfish BMC targets.
.PARAMETER UniFiTarget
    UniFi console targets. Each console is scanned separately.
.PARAMETER UniFiMaxDevicesPerSite
    Maximum UniFi devices per site for monitor planning. Pushes refuse truncated plans.

    Setup-script providers also contribute their native monitor plans to the
    combined master plan. Cisco WLC controllers are scanned separately.

.EXAMPLE
    .\Invoke-WUGDiscoveryRunner.ps1
    # Runs ALL providers, prompts for any missing credentials.

.EXAMPLE
    .\Invoke-WUGDiscoveryRunner.ps1 -RunProxmox 1 -RunHyperV 1 -ProxmoxTarget 'pve.example' -HyperVTarget 'hyperv.example'
    # Runs only Proxmox and Hyper-V; everything else is skipped.

.EXAMPLE
    .\Invoke-WUGDiscoveryRunner.ps1 -NonInteractive -OutputPath C:\Reports
    # Runs all providers that have vault credentials — no prompts.

.NOTES
    Author  : jason@wug.ninja
    Created : 2025-07-13
    Requires: PowerShell 5.1+, DiscoveryHelpers.ps1, DiscoveryProvider-*.ps1
              Provider-specific modules are only needed where the selected
              provider requires them. AWS setup defaults to REST collection.
#>
[CmdletBinding()]
param(
    [bool]$RunAWS,
    [bool]$RunAzure,
    [bool]$RunBigleaf,
    [bool]$RunCertificates,
    [bool]$RunCiscoWLC,
    [bool]$RunConfigDrift,
    [bool]$RunCUCM,
    [bool]$RunDocker,
    [bool]$RunF5,
    [bool]$RunFortinet,
    [bool]$RunGCP,
    [bool]$RunHyperV,
    [bool]$RunLinux,
    [bool]$RunLoadMaster,
    [bool]$RunMSCluster,
    [bool]$RunMSSQL,
    [bool]$RunNvidiaSmi,
    [bool]$RunNetworkNeighbors,
    [bool]$RunNutanix,
    [bool]$RunOCI,
    [bool]$RunProxmox,
    [bool]$RunRedfish,
    [bool]$RunUniFi,
    [bool]$RunVMware,
    [bool]$RunWindowsAttributes,
    [bool]$RunWindowsDiskIO,
    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string[]]$AWSRegion = @('all'),
    [switch]$AWSIncludeCostAndQuota,
    [string]$AWSCostReportPath,
    [hashtable]$AWSUnitPrice,
    [switch]$AzureIncludeCostAndQuota,
    [string[]]$AzureQuotaLocation,
    [string]$AzureCostReportPath,
    [hashtable]$AzureUnitPrice,
    [ValidateSet('PT1H', 'PT6H', 'PT12H', 'P1D', 'P7D')]
    [string]$AzureMetricsTimespan,
    [ValidateRange(0, 2147483647)]
    [int]$AzureMaxPerformanceMonitorsPerDevice,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$AzureTarget,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$AzureSubscriptionFilter,
    [ValidateRange(1, 2147483647)]
    [int]$AzureWUGRestCredentialId,
    [switch]$AzureConfirmSubscriptionVisibility,
    [string[]]$CiscoWLCTarget,
    [string[]]$CertificatesTarget,
    [switch]$CertificatesUseWUGDevices,
    [ValidateRange(1, 65535)]
    [int[]]$CertificatesPorts,
    [ValidateRange(500, 60000)]
    [int]$CertificatesConnectTimeoutMs,
    [ValidateRange(1, 3650)]
    [int]$CertificatesWarningDays,
    [ValidateRange(1, 3650)]
    [int]$CertificatesCriticalDays,
    [ValidateRange(1, 3650)]
    [int]$CertificatesAlertDays,
    [string[]]$ConfigDriftTarget,
    [ValidateNotNullOrEmpty()]
    [string]$ConfigDriftFromWUGGroup,
    [switch]$ConfigDriftUpdateBaseline,
    [switch]$ConfigDriftApproveBaseline,
    [ValidatePattern('^[\w\-\.]+$')]
    [string]$ConfigDriftSshCredentialName,
    [ValidateRange(1, 65535)]
    [int]$ConfigDriftSshPort,
    [ValidateRange(5, 600)]
    [int]$ConfigDriftTimeoutSeconds,
    [ValidateScript({ try { $null = [regex]::new($_); $true } catch { throw "Invalid ConfigDrift ignore regex: $($_.Exception.Message)" } })]
    [string[]]$ConfigDriftIgnorePattern,
    [switch]$ConfigDriftUseGolden,
    [ValidateSet('cisco-ios', 'cisco-nxos', 'cisco-asa', 'linux', 'generic')]
    [string]$ConfigDriftProfile,
    [ValidateNotNullOrEmpty()]
    [string[]]$ConfigDriftCommand,
    [ValidateSet('cisco-hardening', 'cisco-snmp', 'linux-ssh')]
    [string[]]$ConfigDriftPolicyPack,
    [ValidateNotNullOrEmpty()]
    [string]$ConfigDriftStorePath,
    [string[]]$CUCMTarget,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$DockerTarget,
    [ValidateRange(1, 65535)]
    [int]$DockerApiPort = 2375,
    [ValidateRange(1, 65535)] [int]$F5ApiPort,
    [ValidateRange(1, 65535)] [int]$FortinetApiPort,
    [ValidateRange(1, 65535)] [int]$LoadMasterApiPort = 443,
    [ValidateRange(1, 65535)] [int]$NutanixApiPort,
    [ValidateRange(1, 65535)] [int]$ProxmoxApiPort,
    [ValidatePattern('^[0-9a-fA-F]{64}$')] [string]$ProxmoxPinnedCertificateSha256,
    [ValidateRange(1, 2147483647)] [int]$ProxmoxWUGRestCredentialId,
    [ValidateRange(1, 65535)] [int]$RedfishApiPort,
    [ValidateRange(1, 65535)] [int]$UniFiApiPort,
    [ValidateRange(1, 65535)] [int]$VMwareApiPort,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$F5Target,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$FortinetTarget,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$GCPTarget,

    [ValidateRange(1, 2147483647)]
    [int]$GCPWUGRestCredentialId,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$HyperVTarget,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$LoadMasterTarget,

    [ValidateSet('ApiKey', 'Password')]
    [string]$LoadMasterAuthMethod = 'ApiKey',

    [ValidateRange(1, 2147483647)]
    [int]$LoadMasterWUGRestCredentialId,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$NutanixTarget,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$OCITarget,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$OCIRegion,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$ProxmoxTarget,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$VMwareTarget,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$WindowsAttributesTarget,
    [string[]]$WindowsAttributesIncludeAttribute,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$WindowsDiskIOTarget,
    [ValidateSet('Physical', 'Logical')]
    [string]$WindowsDiskIODiskType,
    [string[]]$WindowsDiskIOIncludeCounter,
    [string[]]$WindowsDiskIOExcludeInstance,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$RequiredVpnTunnels,
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$RequiredHaMembers,
    [ValidatePattern('^[^=,;\r\n]+=[^=,;\r\n]+$')]
    [string[]]$RequiredLicenseStatuses,
    [string[]]$MSSQLTarget,
    [string[]]$MSSQLExcludeDatabase,
    [string[]]$MSSQLExcludeInstance,
    [string[]]$MSSQLIncludeCounter,
    [string[]]$MSSQLIncludeInstanceCounter,
    [string[]]$NvidiaSmiTarget,
    [string[]]$LinuxTarget,
    [ValidatePattern('^[\w\-\.]+$')]
    [string]$LinuxSshCredentialName,
    [ValidateRange(1, 65535)]
    [int]$LinuxSshPort,
    [ValidateRange(5, 600)]
    [int]$LinuxTimeoutSeconds,
    [ValidateRange(1, 100)]
    [int]$LinuxDiskWarnPercent,
    [ValidateRange(1, 100)]
    [int]$LinuxDiskFailPercent,
    [ValidateRange(1, 3650)]
    [int]$LinuxPatchWarnDays,
    [ValidateRange(1, 3650)]
    [int]$LinuxPatchFailDays,
    [ValidateRange(1, 65535)]
    [int[]]$LinuxAllowedPort,
    [string[]]$MSClusterTarget,
    [string[]]$MSClusterCounterClass,
    [ValidateRange(0, 5000)]
    [int]$MSClusterMaxPerfMonitorsPerNode,
    [switch]$MSClusterIncludeClusterPerformanceCounters,
    [string[]]$NetworkNeighborsTarget,
    [ValidateSet('BGP', 'EIGRP', 'CDP', 'LLDP')]
    [string[]]$NetworkNeighborsProtocols,
    [ValidateRange(1, 65535)]
    [int]$NetworkNeighborsSnmpPort,
    [switch]$NetworkNeighborsUseSsh,
    [string]$NetworkNeighborsSshCredentialName,
    [ValidatePattern('^[\w\-\.]+$')]
    [string]$SnmpProfile,
    [string[]]$RedfishTarget,
    [switch]$RedfishNoDeepWalk,
    [ValidateRange(1, 2147483647)]
    [int]$RedfishWalkMaxResources,
    [string[]]$UniFiTarget,
    [ValidateRange(1, 2147483647)]
    [int]$UniFiMaxDevicesPerSite = 100,
    [switch]$IncludeProtect,
    [switch]$UseSeparateProtectKey,
    [switch]$PushToWUG,
    [switch]$AllowApiKeyInMonitorLibrary,
    [string]$WUGServer,
    [string]$OutputPath,
    [switch]$SkipDashboard,
    [switch]$NonInteractive
)

# ============================================================================
# region  Smart Selective Mode
# ============================================================================
$runParams = @('RunAWS','RunAzure','RunBigleaf','RunCertificates','RunCiscoWLC','RunConfigDrift','RunCUCM','RunDocker','RunF5','RunFortinet','RunGCP','RunHyperV','RunLinux','RunLoadMaster','RunMSCluster','RunMSSQL','RunNetworkNeighbors','RunNvidiaSmi','RunNutanix','RunOCI','RunProxmox','RunRedfish','RunUniFi','RunVMware','RunWindowsAttributes','RunWindowsDiskIO')
if ($UseSeparateProtectKey -and -not $IncludeProtect) { throw 'UseSeparateProtectKey requires IncludeProtect.' }
$anyExplicit = $runParams | Where-Object { $PSBoundParameters.ContainsKey($_) }
if ($anyExplicit) {
    foreach ($p in $runParams) {
        if (-not $PSBoundParameters.ContainsKey($p)) {
            Set-Variable -Name $p -Value $false
        }
    }
} else {
    foreach ($p in $runParams) { Set-Variable -Name $p -Value $true }
}
if (($RequiredVpnTunnels -or $RequiredHaMembers -or $RequiredLicenseStatuses) -and -not $RunFortinet) {
    throw 'Fortinet required-resource options require Fortinet discovery.'
}
if ($CertificatesUseWUGDevices -and $CertificatesTarget) {
    throw 'Select either explicit certificate targets or -CertificatesUseWUGDevices, not both.'
}
if ($ConfigDriftFromWUGGroup -and $ConfigDriftTarget) {
    throw 'Select either ConfigDrift targets or -ConfigDriftFromWUGGroup, not both.'
}
if (($ConfigDriftUpdateBaseline -or $ConfigDriftApproveBaseline) -and -not $RunConfigDrift) {
    throw 'ConfigDrift baseline options require ConfigDrift discovery.'
}
if ($ConfigDriftUpdateBaseline -and $ConfigDriftApproveBaseline) {
    throw 'Select either ConfigDrift baseline update or approval, not both.'
}
if ($PSBoundParameters.ContainsKey('ConfigDriftFromWUGGroup') -and
    ([string]::IsNullOrWhiteSpace($ConfigDriftFromWUGGroup) -or -not $RunConfigDrift)) {
    throw 'ConfigDrift group targeting requires a nonempty group and ConfigDrift discovery.'
}
if ($RunAzure -and $AzureIncludeCostAndQuota -and $PushToWUG -and $SkipDashboard) {
    throw 'Azure cost reporting requires a dashboard action when pushing to WUG.'
}
if ((@('AWSIncludeCostAndQuota', 'AWSCostReportPath', 'AWSUnitPrice') | Where-Object { $PSBoundParameters.ContainsKey($_) }) -and -not $RunAWS) {
    throw 'AWS cost options require AWS discovery.'
}
if ((@('AzureIncludeCostAndQuota', 'AzureQuotaLocation', 'AzureCostReportPath', 'AzureUnitPrice', 'AzureMetricsTimespan', 'AzureMaxPerformanceMonitorsPerDevice') |
    Where-Object { $PSBoundParameters.ContainsKey($_) }) -and -not $RunAzure) {
    throw 'Azure cost and metrics options require Azure discovery.'
}
if (($PSBoundParameters.ContainsKey('AWSCostReportPath') -or $PSBoundParameters.ContainsKey('AWSUnitPrice')) -and -not $AWSIncludeCostAndQuota) {
    throw 'An AWS cost report path or unit prices requires -AWSIncludeCostAndQuota.'
}
if (($PSBoundParameters.ContainsKey('AzureCostReportPath') -or $PSBoundParameters.ContainsKey('AzureQuotaLocation') -or
    $PSBoundParameters.ContainsKey('AzureUnitPrice')) -and -not $AzureIncludeCostAndQuota) {
    throw 'Azure cost report path, quota locations and unit prices require -AzureIncludeCostAndQuota.'
}
if ($PushToWUG) {
    $unsupportedPush = @($runParams | Where-Object {
        (Get-Variable -Name $_ -ValueOnly) -and $_ -notin @('RunAWS', 'RunAzure', 'RunBigleaf', 'RunCertificates', 'RunCiscoWLC', 'RunConfigDrift', 'RunCUCM', 'RunDocker', 'RunF5', 'RunFortinet', 'RunGCP', 'RunHyperV', 'RunLinux', 'RunLoadMaster', 'RunMSCluster', 'RunMSSQL', 'RunNetworkNeighbors', 'RunNvidiaSmi', 'RunNutanix', 'RunProxmox', 'RunRedfish', 'RunUniFi', 'RunVMware', 'RunWindowsAttributes', 'RunWindowsDiskIO')
    })
    if ($unsupportedPush.Count) {
        throw "Runner WUG push currently supports only AWS, Azure, Bigleaf, Certificates, CiscoWLC, ConfigDrift, CUCM, Docker, F5, Fortinet, GCP, HyperV, Linux, LoadMaster, MSCluster, MSSQL, NetworkNeighbors, NvidiaSmi, Nutanix, Proxmox, Redfish, UniFi, VMware, WindowsAttributes and WindowsDiskIO; select supported providers explicitly. Unsupported: $($unsupportedPush -join ', ')."
    }
    if ($RunUniFi -and -not $AllowApiKeyInMonitorLibrary) {
        throw 'UniFi WUG push requires -AllowApiKeyInMonitorLibrary after reviewing the API-key storage risk.'
    }
    if ($RunLoadMaster -and ($LoadMasterAuthMethod -ne 'Password' -or
        -not $LoadMasterTarget -or @($LoadMasterTarget).Count -ne 1 -or $LoadMasterTarget[0] -notmatch '^[A-Za-z0-9._:-]+$' -or -not $LoadMasterWUGRestCredentialId)) {
        throw 'LoadMaster runner push requires a valid target, Password authentication, and an explicit WUG REST credential ID.'
    }
    if ($RunGCP -and (-not $GCPTarget -or -not $GCPWUGRestCredentialId)) {
        throw 'GCP runner push requires explicit project IDs and an existing WUG OAuth2 REST credential ID.'
    }
    if ($RunProxmox -and ($ProxmoxTarget -notmatch '^[A-Za-z0-9._-]+$' -or
        -not $ProxmoxPinnedCertificateSha256 -or -not $ProxmoxWUGRestCredentialId)) {
        throw 'Proxmox runner push requires one explicit target, pinned TLS, and an existing WUG REST credential ID.'
    }
    if ($RunAzure -and (
        $AzureTarget -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or
        $AzureSubscriptionFilter -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or
        $AzureWUGRestCredentialId -le 0 -or -not $AzureConfirmSubscriptionVisibility)) {
        throw 'Azure runner push requires an explicit tenant and subscription ID, an existing WUG OAuth2 REST credential, and visibility confirmation. WUG was not changed.'
    }
}
if ($ProxmoxWUGRestCredentialId -and (-not $PushToWUG -or -not $RunProxmox)) {
    throw '-ProxmoxWUGRestCredentialId requires an explicit Proxmox runner push.'
}
if ($PSBoundParameters.ContainsKey('LoadMasterWUGRestCredentialId') -and (-not $PushToWUG -or -not $RunLoadMaster)) {
    throw '-LoadMasterWUGRestCredentialId requires an explicit LoadMaster runner push.'
}
if ($PSBoundParameters.ContainsKey('GCPWUGRestCredentialId') -and (-not $PushToWUG -or -not $RunGCP)) {
    throw '-GCPWUGRestCredentialId requires an explicit GCP runner push.'
}
if (($PSBoundParameters.ContainsKey('AzureWUGRestCredentialId') -or $AzureConfirmSubscriptionVisibility) -and
    (-not $PushToWUG -or -not $RunAzure)) {
    throw 'Azure WUG credential and visibility confirmation require an explicit Azure runner push.'
}
# endregion

# ============================================================================
# region  Output Directory
# ============================================================================
if (-not $OutputPath) {
    $OutputPath = Join-Path $env:TEMP 'DiscoveryRunner'
}
if (-not (Test-Path $OutputPath)) {
    New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
}
$timestamp = (Get-Date).ToString('yyyyMMdd_HHmmss')
$runId = "$timestamp-$([guid]::NewGuid().ToString('N'))"
# endregion

# ============================================================================
# region  Dot-source Helpers
# ============================================================================
$scriptDir   = Split-Path $MyInvocation.MyCommand.Path -Parent
$discoveryDir = Join-Path (Split-Path $scriptDir -Parent) 'discovery'
$helpersRoot  = Split-Path $scriptDir -Parent

. (Join-Path $discoveryDir 'DiscoveryHelpers.ps1')
if ($PSBoundParameters.ContainsKey('AWSUnitPrice') -or $PSBoundParameters.ContainsKey('AzureUnitPrice')) {
    . (Join-Path $discoveryDir 'DiscoveryCloudOptions.ps1')
    if ($PSBoundParameters.ContainsKey('AWSUnitPrice')) { $AWSUnitPrice = ConvertTo-DiscoveryCloudUnitPrice -UnitPrice $AWSUnitPrice }
    if ($PSBoundParameters.ContainsKey('AzureUnitPrice')) { $AzureUnitPrice = ConvertTo-DiscoveryCloudUnitPrice -UnitPrice $AzureUnitPrice }
}

$providerScripts = @{
    AWS      = Join-Path $discoveryDir 'DiscoveryProvider-AWS.ps1'
    Azure    = Join-Path $discoveryDir 'DiscoveryProvider-Azure.ps1'
    Bigleaf  = Join-Path $discoveryDir 'DiscoveryProvider-Bigleaf.ps1'
    Docker   = Join-Path $discoveryDir 'DiscoveryProvider-Docker.ps1'
    F5       = Join-Path $discoveryDir 'DiscoveryProvider-F5.ps1'
    Fortinet = Join-Path $discoveryDir 'DiscoveryProvider-Fortinet.ps1'
    GCP      = Join-Path $discoveryDir 'DiscoveryProvider-GCP.ps1'
    HyperV      = Join-Path $discoveryDir 'DiscoveryProvider-HyperV.ps1'
    LoadMaster = Join-Path $discoveryDir 'DiscoveryProvider-LoadMaster.ps1'
    Nutanix    = Join-Path $discoveryDir 'DiscoveryProvider-Nutanix.ps1'
    OCI      = Join-Path $discoveryDir 'DiscoveryProvider-OCI.ps1'
    VMware   = Join-Path $discoveryDir 'DiscoveryProvider-VMware.ps1'
    WindowsAttributes = Join-Path $discoveryDir 'DiscoveryProvider-Windows.ps1'
    WindowsDiskIO     = Join-Path $discoveryDir 'DiscoveryProvider-Windows.ps1'
}

$helperScripts = @{
    AWS      = Join-Path $helpersRoot 'aws\AWSHelpers.ps1'
    Azure    = Join-Path $helpersRoot 'azure\AzureHelpers.ps1'
    Bigleaf  = Join-Path $helpersRoot 'bigleaf\BigleafHelpers.ps1'
    Docker   = Join-Path $helpersRoot 'docker\DockerHelpers.ps1'
    F5       = Join-Path $helpersRoot 'f5\F5Helpers.ps1'
    Fortinet = Join-Path $helpersRoot 'fortinet\FortinetHelpers.ps1'
    GCP      = Join-Path $helpersRoot 'gcp\GCPHelpers.ps1'
    HyperV      = Join-Path $helpersRoot 'hyperv\HypervHelpers.ps1'
    LoadMaster = $null                                                  # No separate helper file
    Nutanix    = Join-Path $helpersRoot 'nutanix\NutanixHelpers.ps1'
    OCI      = Join-Path $helpersRoot 'oci\OCIHelpers.ps1'
    VMware   = Join-Path $helpersRoot 'vmware\VMwareHelpers.ps1'
    WindowsAttributes = $null                                       # Uses DiscoveryProvider-Windows.ps1 directly
    WindowsDiskIO     = $null                                       # Uses DiscoveryProvider-Windows.ps1 directly
}
# endregion

# ============================================================================
# region  Test Framework (matches Invoke-WUGHelperTest.ps1)
# ============================================================================
$script:TestResults = [System.Collections.Generic.List[PSCustomObject]]::new()

function Record-Test {
    param(
        [string]$Cmdlet,
        [string]$Endpoint,
        [string]$Status,
        [string]$Detail = ''
    )
    $script:TestResults.Add([PSCustomObject]@{
        Cmdlet   = $Cmdlet
        Endpoint = $Endpoint
        Status   = $Status
        Detail   = $Detail
    })
    $color = switch ($Status) { 'Pass' { 'Green' } 'Fail' { 'Red' } default { 'Yellow' } }
    Write-Host "  [$Status] $Cmdlet  ($Endpoint)  $Detail" -ForegroundColor $color
}

function Invoke-Test {
    param(
        [string]$Cmdlet,
        [string]$Endpoint,
        [scriptblock]$Test
    )
    try {
        $null = & $Test
        Record-Test -Cmdlet $Cmdlet -Endpoint $Endpoint -Status 'Pass'
    }
    catch {
        Record-Test -Cmdlet $Cmdlet -Endpoint $Endpoint -Status 'Fail' -Detail $_.Exception.Message
    }
}

function Export-TestResultsHtml {
    param(
        [Parameter(Mandatory)]$TestResults,
        [Parameter(Mandatory)][string]$OutputPath,
        [Parameter(Mandatory)][string]$TemplatePath,
        [string]$ReportTitle = 'Discovery Runner Results'
    )
    if (-not (Test-Path $TemplatePath)) {
        Write-Warning "Report template not found at $TemplatePath - skipping HTML report."
        return $false
    }
    $columns = @(
        @{ field = 'Cmdlet';   title = 'Cmdlet';   sortable = $true; searchable = $true }
        @{ field = 'Endpoint'; title = 'Endpoint'; sortable = $true; searchable = $true }
        @{ field = 'Status';   title = 'Status';   sortable = $true; searchable = $true; formatter = 'formatStatus' }
        @{ field = 'Detail';   title = 'Detail';   sortable = $true; searchable = $true }
    )
    $columnsJson = $columns | ConvertTo-Json -Depth 5 -Compress
    $dataRows = @($TestResults | Select-Object Cmdlet, Endpoint, Status, Detail)
    $dataJson = ConvertTo-Json -InputObject $dataRows -Depth 5 -Compress
    $tableConfig = @"
        columns: $columnsJson,
        data: $dataJson
"@
    $html = Get-Content -Path $TemplatePath -Raw
    $html = $html -replace 'replaceThisHere', $tableConfig
    $html = $html -replace 'ReplaceYourReportNameHere', $ReportTitle
    $html = $html -replace 'ReplaceUpdateTimeHere', (Get-Date).ToString('yyyy-MM-dd HH:mm:ss')
    $statusFn = @"

    function formatStatus(value) {
        if (value === 'Pass') return '<span class="badge bg-success">Pass</span>';
        if (value === 'Fail') return '<span class="badge bg-danger">Fail</span>';
        if (value === 'Skipped') return '<span class="badge bg-warning text-dark">Skipped</span>';
        return value;
    }

"@
    $html = $html.Replace('    function escapeHtml(text) {', "${statusFn}    function escapeHtml(text) {")
    $html = $html -replace '(?s)return rows\.map\(row => \(\{.*?\}\)\);', 'return rows;'
    Set-Content -Path $OutputPath -Value $html -Encoding UTF8
    return $true
}
# endregion

# ============================================================================
# region  Provider Configurations
# ============================================================================
# Each entry defines: targets, port/protocol, vault credential name,
# module dependencies, and dashboard export function name.
# Appliance and hypervisor targets must be supplied explicitly.

$ProviderConfig = [ordered]@{
    Certificates = @{ Toggle = [ref]$RunCertificates; Targets = $CertificatesTarget; SetupScript = 'Setup-Certificates-Discovery.ps1' }
    CiscoWLC = @{ Toggle = [ref]$RunCiscoWLC; Targets = $CiscoWLCTarget; SetupScript = 'Setup-CiscoWLC-Discovery.ps1' }
    ConfigDrift = @{ Toggle = [ref]$RunConfigDrift; Targets = $ConfigDriftTarget; SetupScript = 'Setup-ConfigDrift-Discovery.ps1' }
    CUCM = @{ Toggle = [ref]$RunCUCM; Targets = $CUCMTarget; SetupScript = 'Setup-CUCM-Discovery.ps1' }
    Docker = @{ Toggle = [ref]$RunDocker; Targets = $DockerTarget; SetupScript = 'Setup-Docker-Discovery.ps1' }
    F5 = @{ Toggle = [ref]$RunF5; Targets = $F5Target; SetupScript = 'Setup-F5-Discovery.ps1' }
    Fortinet = @{ Toggle = [ref]$RunFortinet; Targets = $FortinetTarget; SetupScript = 'Setup-Fortinet-Discovery.ps1' }
    Linux = @{ Toggle = [ref]$RunLinux; Targets = $LinuxTarget; SetupScript = 'Setup-Linux-Discovery.ps1' }
    MSCluster = @{ Toggle = [ref]$RunMSCluster; Targets = $MSClusterTarget; SetupScript = 'Setup-MSCluster-Discovery.ps1' }
    MSSQL = @{ Toggle = [ref]$RunMSSQL; Targets = $MSSQLTarget; SetupScript = 'Setup-MSSQL-Discovery.ps1' }
    NetworkNeighbors = @{ Toggle = [ref]$RunNetworkNeighbors; Targets = $NetworkNeighborsTarget; SetupScript = 'Setup-NetworkNeighbors-Discovery.ps1' }
    NvidiaSmi = @{ Toggle = [ref]$RunNvidiaSmi; Targets = $NvidiaSmiTarget; SetupScript = 'Setup-NvidiaSmi-Discovery.ps1' }
    Redfish = @{ Toggle = [ref]$RunRedfish; Targets = $RedfishTarget; SetupScript = 'Setup-Redfish-Discovery.ps1' }
    UniFi = @{ Toggle = [ref]$RunUniFi; Targets = $UniFiTarget; SetupScript = 'Setup-UniFi-Discovery.ps1' }
    WindowsAttributes = @{ Toggle = [ref]$RunWindowsAttributes; Targets = $WindowsAttributesTarget; SetupScript = 'Setup-WindowsAttributes-Discovery.ps1' }
    WindowsDiskIO = @{ Toggle = [ref]$RunWindowsDiskIO; Targets = $WindowsDiskIOTarget; SetupScript = 'Setup-WindowsDiskIO-Discovery.ps1' }
    AWS = @{
        Toggle        = [ref]$RunAWS
        Targets       = @($AWSRegion)
        SetupScript   = 'Setup-AWS-Discovery.ps1'
    }
    Azure = @{
        Toggle        = [ref]$RunAzure
        Targets       = @($AzureTarget | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        SetupScript   = 'Setup-Azure-Discovery.ps1'
    }
    Bigleaf = @{
        Toggle        = [ref]$RunBigleaf
        Targets       = @('bigleaf')                 # Uses Bigleaf API (cloud-based)
        SetupScript   = 'Setup-Bigleaf-Discovery.ps1'
    }
    GCP = @{
        Toggle        = [ref]$RunGCP
        Targets       = @($GCPTarget | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        SetupScript   = 'Setup-GCP-Discovery.ps1'
        Port          = $null
        Protocol      = $null
        VaultName     = 'GCP.ServiceAccount'
        CredType      = 'FilePath'
        Modules       = @()                          # Requires gcloud CLI
        HelperFile    = 'GCP'
        ProviderFile  = 'GCP'
        DashboardFunc = 'Export-DynamicDashboardHtml'
        DashboardFile = 'GCP-Dashboard.html'
        GetDashData   = $null
    }
    HyperV = @{
        Toggle        = [ref]$RunHyperV
        Targets       = @($HyperVTarget | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        SetupScript   = 'Setup-HyperV-Discovery.ps1'
    }
    LoadMaster = @{
        Toggle        = [ref]$RunLoadMaster
        Targets       = @($LoadMasterTarget | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        SetupScript   = 'Setup-LoadMaster-Discovery.ps1'
    }
    Nutanix = @{
        Toggle        = [ref]$RunNutanix
        Targets       = @($NutanixTarget | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        SetupScript   = 'Setup-Nutanix-Discovery.ps1'
    }
    OCI = @{
        Toggle        = [ref]$RunOCI
        Targets       = @($OCITarget | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        SetupScript   = 'Setup-OCI-Discovery.ps1'
    }
    Proxmox = @{
        Toggle        = [ref]$RunProxmox
        Targets       = @($ProxmoxTarget | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        SetupScript   = 'Setup-Proxmox-Discovery.ps1'
    }
    VMware = @{
        Toggle        = [ref]$RunVMware
        Targets       = @($VMwareTarget | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
        SetupScript   = 'Setup-VMware-Discovery.ps1'
    }
}
# endregion

# ============================================================================
# region  Credential Resolver (delegates to shared Resolve-DiscoveryCredential)
# ============================================================================
function Resolve-ProviderCredential {
    param(
        [string]$ProviderName,
        [string]$VaultName,
        [string]$CredType,
        [bool]$AllowPrompt = $true
    )

    $resolveParams = @{ ProviderLabel = $ProviderName; CredType = $CredType }

    if ($VaultName) {
        $resolveParams['Name'] = $VaultName
    } else {
        if ($AllowPrompt) {
            Write-Warning "  No vault name configured for $ProviderName."
            $VaultName = Read-Host -Prompt "  Vault credential name for $ProviderName"
            if ([string]::IsNullOrWhiteSpace($VaultName)) { return $null }
            $resolveParams['Name'] = $VaultName
        } else {
            return $null
        }
    }

    if (-not $AllowPrompt) { $resolveParams['NonInteractive'] = $true }

    return (Resolve-DiscoveryCredential @resolveParams)
}
# endregion

# ============================================================================
# region  Module Check
# ============================================================================
function Test-ProviderModules {
    param([string[]]$Modules)
    foreach ($mod in $Modules) {
        if (-not (Get-Module -ListAvailable -Name $mod -ErrorAction SilentlyContinue)) {
            return $false
        }
    }
    return $true
}
# endregion

# ============================================================================
# region  MAIN — Banner
# ============================================================================
$bannerProviders = @()
foreach ($name in $ProviderConfig.Keys) {
    if ($ProviderConfig[$name].Toggle.Value) { $bannerProviders += $name }
}

Write-Host ''
Write-Host '  ============================================================' -ForegroundColor DarkCyan
Write-Host '   WhatsUpGoldPS Discovery Runner  &#x1F977;' -ForegroundColor Cyan
Write-Host '  ============================================================' -ForegroundColor DarkCyan
Write-Host "   Providers : $($bannerProviders -join ', ')" -ForegroundColor White
Write-Host "   Output    : $OutputPath" -ForegroundColor White
Write-Host "   Timestamp : $timestamp" -ForegroundColor White
Write-Host '  ============================================================' -ForegroundColor DarkCyan
Write-Host ''
# endregion

# ============================================================================
# region  MAIN — Provider Loop
# ============================================================================
$masterPlan = [System.Collections.Generic.List[PSCustomObject]]::new()
$providerSummary = [System.Collections.Generic.List[PSCustomObject]]::new()

foreach ($providerName in $ProviderConfig.Keys) {
    $cfg = $ProviderConfig[$providerName]
    if (-not $cfg.Toggle.Value) { continue }

    Write-Host "--- $providerName ---" -ForegroundColor Cyan

    if ($cfg.SetupScript) {
        if (-not $cfg.Targets -and -not ($providerName -eq 'Certificates' -and $CertificatesUseWUGDevices) -and
            -not ($providerName -eq 'ConfigDrift' -and $ConfigDriftFromWUGGroup)) {
            $detail = "Specify -${providerName}Target for runner discovery."
            $status = if ($PushToWUG) { 'Fail' } else { 'Skipped' }
            Record-Test -Cmdlet "$providerName Discovery" -Endpoint 'Targets' -Status $status -Detail $detail
            $providerSummary.Add([PSCustomObject]@{ Provider = $providerName; Status = $status; Items = 0; Detail = $detail })
            continue
        }
        $setupPath = Join-Path $discoveryDir $cfg.SetupScript
        $setupOutput = Join-Path $OutputPath "$providerName-$runId"
        $setupAction = if ($PushToWUG) {
            if ($SkipDashboard) { 'PushToWUG' } else { 'DashboardAndPush' }
        } elseif ($SkipDashboard) { 'ExportJSON' } else { 'Dashboard' }
        $runs = if ($providerName -in @('CiscoWLC', 'F5', 'Fortinet', 'Redfish', 'UniFi')) { @($cfg.Targets) } else { @('all') }
        $runIndex = 0
        foreach ($run in $runs) {
            $runIndex++
            $runTargets = if ($providerName -in @('CiscoWLC', 'F5', 'Fortinet', 'Redfish', 'UniFi')) { @($run) } else { @($cfg.Targets) }
            $runOutput = if ($providerName -in @('CiscoWLC', 'UniFi')) { Join-Path $setupOutput "controller-$runIndex" }
                elseif ($providerName -eq 'Redfish') { Join-Path $setupOutput "bmc-$runIndex" }
                elseif ($providerName -in @('F5', 'Fortinet')) { Join-Path $setupOutput "target-$runIndex" }
                else { $setupOutput }
            try {
                if (-not (Test-Path -LiteralPath $setupPath)) { throw "Setup script not found: $setupPath" }
                New-Item -ItemType Directory -Path $runOutput -Force -ErrorAction Stop | Out-Null
                $nativePlanPath = Join-Path $runOutput 'monitor-plan.clixml'
                $setupArgs = @{ Target = $runTargets; Action = $setupAction; OutputPath = $runOutput; PlanOutputPath = $nativePlanPath; ErrorAction = 'Stop' }
                if ($providerName -eq 'Certificates') {
                    if ($CertificatesUseWUGDevices) {
                        $null = $setupArgs.Remove('Target')
                        $setupArgs.UseWUGDevices = $true
                    }
                    foreach ($entry in @(@('CertificatesPorts', 'Ports'), @('CertificatesConnectTimeoutMs', 'ConnectTimeoutMs'),
                        @('CertificatesWarningDays', 'WarningDays'), @('CertificatesCriticalDays', 'CriticalDays'),
                        @('CertificatesAlertDays', 'AlertDays'))) {
                        if ($PSBoundParameters.ContainsKey($entry[0])) { $setupArgs[$entry[1]] = Get-Variable -Name $entry[0] -ValueOnly }
                    }
                }
                if ($providerName -eq 'NetworkNeighbors') {
                    foreach ($entry in @(@('NetworkNeighborsProtocols', 'Protocols'), @('NetworkNeighborsSnmpPort', 'SnmpPort'),
                        @('NetworkNeighborsUseSsh', 'UseSsh'), @('NetworkNeighborsSshCredentialName', 'SshCredentialName'))) {
                        if ($PSBoundParameters.ContainsKey($entry[0])) { $setupArgs[$entry[1]] = Get-Variable -Name $entry[0] -ValueOnly }
                    }
                }
                if ($providerName -eq 'Redfish') {
                    if ($PSBoundParameters.ContainsKey('RedfishNoDeepWalk')) { $setupArgs.NoDeepWalk = [bool]$RedfishNoDeepWalk }
                    if ($PSBoundParameters.ContainsKey('RedfishWalkMaxResources')) { $setupArgs.WalkMaxResources = $RedfishWalkMaxResources }
                }
                if ($providerName -eq 'Linux') {
                    foreach ($entry in @(@('LinuxSshCredentialName', 'SshCredentialName'),
                        @('LinuxSshPort', 'SshPort'), @('LinuxTimeoutSeconds', 'TimeoutSeconds'),
                        @('LinuxDiskWarnPercent', 'DiskWarnPercent'), @('LinuxDiskFailPercent', 'DiskFailPercent'),
                        @('LinuxPatchWarnDays', 'PatchWarnDays'), @('LinuxPatchFailDays', 'PatchFailDays'),
                        @('LinuxAllowedPort', 'AllowedPort'))) {
                        if ($PSBoundParameters.ContainsKey($entry[0])) { $setupArgs[$entry[1]] = Get-Variable -Name $entry[0] -ValueOnly }
                    }
                }
                foreach ($entry in @(
                    @('MSCluster', 'MSClusterCounterClass', 'CounterClass'),
                    @('MSCluster', 'MSClusterMaxPerfMonitorsPerNode', 'MaxPerfMonitorsPerNode'),
                    @('MSCluster', 'MSClusterIncludeClusterPerformanceCounters', 'IncludeClusterPerformanceCounters'),
                    @('MSSQL', 'MSSQLExcludeDatabase', 'ExcludeDatabase'), @('MSSQL', 'MSSQLExcludeInstance', 'ExcludeInstance'),
                    @('MSSQL', 'MSSQLIncludeCounter', 'IncludeCounter'), @('MSSQL', 'MSSQLIncludeInstanceCounter', 'IncludeInstanceCounter'),
                    @('WindowsAttributes', 'WindowsAttributesIncludeAttribute', 'IncludeAttribute'),
                    @('WindowsDiskIO', 'WindowsDiskIODiskType', 'DiskType'),
                    @('WindowsDiskIO', 'WindowsDiskIOIncludeCounter', 'IncludeCounter'),
                    @('WindowsDiskIO', 'WindowsDiskIOExcludeInstance', 'ExcludeInstance'))) {
                    if ($providerName -eq $entry[0] -and $PSBoundParameters.ContainsKey($entry[1])) {
                        $setupArgs[$entry[2]] = Get-Variable -Name $entry[1] -ValueOnly
                    }
                }
                if ($providerName -eq 'Azure') {
                    $setupArgs.Target = $AzureTarget
                    if ($AzureSubscriptionFilter) { $setupArgs.SubscriptionFilter = $AzureSubscriptionFilter }
                    foreach ($entry in @(@('AzureIncludeCostAndQuota', 'IncludeCostAndQuota'), @('AzureQuotaLocation', 'QuotaLocation'),
                        @('AzureCostReportPath', 'CostReportPath'), @('AzureMetricsTimespan', 'MetricsTimespan'),
                        @('AzureMaxPerformanceMonitorsPerDevice', 'MaxPerformanceMonitorsPerDevice'))) {
                        if ($PSBoundParameters.ContainsKey($entry[0])) { $setupArgs[$entry[1]] = Get-Variable -Name $entry[0] -ValueOnly }
                    }
                    if ($PSBoundParameters.ContainsKey('AzureUnitPrice')) { $setupArgs.UnitPrice = $AzureUnitPrice }
                    if ($PushToWUG) {
                        $setupArgs.WUGRestCredentialId = $AzureWUGRestCredentialId
                        $setupArgs.ConfirmSubscriptionVisibility = $true
                        $setupArgs.RequireCompletePush = $true
                    }
                }
                if ($providerName -eq 'AWS') {
                    if ($PSBoundParameters.ContainsKey('AWSIncludeCostAndQuota')) { $setupArgs.IncludeCostAndQuota = [bool]$AWSIncludeCostAndQuota }
                    if ($PSBoundParameters.ContainsKey('AWSCostReportPath')) { $setupArgs.CostReportPath = $AWSCostReportPath }
                    if ($PSBoundParameters.ContainsKey('AWSUnitPrice')) { $setupArgs.UnitPrice = $AWSUnitPrice }
                }
                if ($providerName -eq 'OCI') {
                    $setupArgs.Target = $OCITarget
                    if ($OCIRegion) { $setupArgs.Region = $OCIRegion }
                }
                if ($providerName -eq 'Bigleaf') { $setupArgs.Target = [string]$cfg.Targets[0] }
                if ($providerName -eq 'VMware') { $setupArgs.Target = $VMwareTarget }
                if ($providerName -eq 'Proxmox' -or (-not $PushToWUG -and $providerName -in @(
                    'AWS', 'Azure', 'Bigleaf', 'CiscoWLC', 'CUCM', 'Docker', 'F5', 'Fortinet',
                    'GCP', 'HyperV', 'LoadMaster', 'MSCluster', 'MSSQL', 'Nutanix', 'NvidiaSmi', 'OCI', 'VMware',
                    'WindowsAttributes', 'WindowsDiskIO'
                ))) { $setupArgs.SkipDashboardDeployment = $true }
                if ($providerName -eq 'Proxmox' -and $ProxmoxPinnedCertificateSha256) {
                    $setupArgs.PinnedCertificateSha256 = $ProxmoxPinnedCertificateSha256
                }
                if ($providerName -eq 'Proxmox' -and $PushToWUG) {
                    $setupArgs.WUGRestCredentialId = $ProxmoxWUGRestCredentialId
                    $setupArgs.RequireCompletePush = $true
                }
                if ($providerName -eq 'Docker') { $setupArgs.ApiPort = $DockerApiPort }
                if ($providerName -eq 'LoadMaster') {
                    $setupArgs.ApiPort = $LoadMasterApiPort
                    $setupArgs.AuthMethod = $LoadMasterAuthMethod
                    if ($PushToWUG) {
                        $setupArgs.WUGRestCredentialId = @($LoadMasterWUGRestCredentialId)
                        $setupArgs.RequireCompletePush = $true
                    }
                }
                if ($providerName -eq 'GCP' -and $PushToWUG) {
                    $setupArgs.WUGRestCredentialId = $GCPWUGRestCredentialId
                    $setupArgs.RequireCompletePush = $true
                }
                if ($SnmpProfile -and $providerName -in @('CiscoWLC', 'CUCM', 'NetworkNeighbors')) { $setupArgs.SnmpProfile = $SnmpProfile }
                $portParameter = "${providerName}ApiPort"
                if ($providerName -in @('F5', 'Fortinet', 'Nutanix', 'Proxmox', 'Redfish', 'UniFi', 'VMware') -and $PSBoundParameters.ContainsKey($portParameter)) {
                    $setupArgs.ApiPort = Get-Variable -Name $portParameter -ValueOnly
                }
                if ($providerName -eq 'ConfigDrift') {
                    if ($ConfigDriftFromWUGGroup) {
                        $null = $setupArgs.Remove('Target')
                        $setupArgs.FromWUGGroup = $ConfigDriftFromWUGGroup
                    }
                    foreach ($entry in @(@('ConfigDriftProfile', 'Profile'), @('ConfigDriftCommand', 'Command'), @('ConfigDriftPolicyPack', 'PolicyPack'), @('ConfigDriftStorePath', 'StorePath'),
                        @('ConfigDriftSshCredentialName', 'SshCredentialName'), @('ConfigDriftSshPort', 'SshPort'),
                        @('ConfigDriftTimeoutSeconds', 'TimeoutSeconds'), @('ConfigDriftIgnorePattern', 'IgnorePattern'),
                        @('ConfigDriftUseGolden', 'UseGolden'), @('ConfigDriftUpdateBaseline', 'UpdateBaseline'),
                        @('ConfigDriftApproveBaseline', 'ApproveBaseline'))) {
                        if ($PSBoundParameters.ContainsKey($entry[0])) { $setupArgs[$entry[1]] = Get-Variable -Name $entry[0] -ValueOnly }
                    }
                }
                if ($providerName -eq 'UniFi') {
                    $setupArgs.Target = [string]$run
                    $setupArgs.MaxDevicesPerSite = $UniFiMaxDevicesPerSite
                    if ($IncludeProtect) { $setupArgs.IncludeProtect = $true }
                    if ($UseSeparateProtectKey) { $setupArgs.UseSeparateProtectKey = $true }
                    if ($PushToWUG) { $setupArgs.AllowApiKeyInMonitorLibrary = $true }
                }
                if ($providerName -eq 'Fortinet') {
                    foreach ($name in @('RequiredVpnTunnels', 'RequiredHaMembers', 'RequiredLicenseStatuses')) {
                        $values = Get-Variable -Name $name -ValueOnly
                        if ($values) { $setupArgs[$name] = $values }
                    }
                }
                if ($providerName -in @('AWS', 'Bigleaf', 'Linux', 'NetworkNeighbors', 'NvidiaSmi', 'Nutanix', 'Redfish', 'VMware', 'WindowsAttributes', 'WindowsDiskIO') -and $PushToWUG) { $setupArgs.RequireCompletePush = $true }
                if (($PushToWUG -or ($providerName -eq 'ConfigDrift' -and $ConfigDriftFromWUGGroup)) -and $WUGServer) { $setupArgs.WUGServer = $WUGServer }
                if ($NonInteractive) { $setupArgs.NonInteractive = $true }
                if ($providerName -eq 'Proxmox') {
                    $tlsCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
                    $tlsProtocol = [Net.ServicePointManager]::SecurityProtocol
                    $connectionLimit = [Net.ServicePointManager]::DefaultConnectionLimit
                    $expectContinue = [Net.ServicePointManager]::Expect100Continue
                    try { & $setupPath @setupArgs }
                    finally {
                        [Net.ServicePointManager]::ServerCertificateValidationCallback = $tlsCallback
                        [Net.ServicePointManager]::SecurityProtocol = $tlsProtocol
                        [Net.ServicePointManager]::DefaultConnectionLimit = $connectionLimit
                        [Net.ServicePointManager]::Expect100Continue = $expectContinue
                    }
                }
                else { & $setupPath @setupArgs }
                if (-not (Test-Path -LiteralPath $nativePlanPath)) { throw "$providerName did not produce a monitor plan." }
                $nativePlan = @(foreach ($item in (Import-Clixml -LiteralPath $nativePlanPath -ErrorAction Stop)) { $item })
                if ($nativePlan.Count -eq 0) {
                    $detail = "No monitor plan items were produced. Provider-specific output: $runOutput"
                    $status = if ($PushToWUG) { 'Fail' } else { 'Skipped' }
                    Record-Test -Cmdlet "$providerName Discovery" -Endpoint ($runTargets -join ', ') -Status $status -Detail $detail
                    $providerSummary.Add([PSCustomObject]@{ Provider = $providerName; Status = $status; Items = 0; Detail = $detail })
                    continue
                }
                $extension = if ($SkipDashboard) { '*.json' } else { '*.html' }
                if (-not ($PushToWUG -and $SkipDashboard) -and -not @(Get-ChildItem -LiteralPath $runOutput -Filter $extension -File -Recurse -ErrorAction Stop).Count) {
                    throw "No $extension output was generated in $runOutput."
                }
                if ($providerName -notin @('AWS', 'Azure', 'Bigleaf', 'GCP', 'OCI', 'CiscoWLC', 'UniFi', 'MSCluster')) {
                    foreach ($target in $runTargets) {
                        if (-not @($nativePlan | Where-Object { $_.DeviceIP -eq $target -or $_.DeviceName -eq $target }).Count) {
                            $targetStatus = if ($PushToWUG) { 'Fail' } else { 'Skipped' }
                            Record-Test -Cmdlet "$providerName Target" -Endpoint $target -Status $targetStatus -Detail 'No monitor plan items for this target.'
                        }
                    }
                }
                foreach ($item in $nativePlan) { $masterPlan.Add($item) }
                Record-Test -Cmdlet "$providerName Discovery" -Endpoint ($runTargets -join ', ') -Status 'Pass'
                $providerSummary.Add([PSCustomObject]@{ Provider = $providerName; Status = 'OK'; Items = $nativePlan.Count; Detail = "Provider-specific output: $runOutput" })
            }
            catch {
                Record-Test -Cmdlet "$providerName Discovery" -Endpoint ($runTargets -join ', ') -Status 'Fail' -Detail $_.Exception.Message
                $providerSummary.Add([PSCustomObject]@{ Provider = $providerName; Status = 'Failed'; Items = 0; Detail = $_.Exception.Message })
            }
        }
        continue
    }

    if ($providerName -eq 'LoadMaster' -and -not $cfg.Targets.Count) {
        $detail = "Specify -${providerName}Target for runner discovery."
        Record-Test -Cmdlet "$providerName Discovery" -Endpoint 'Targets' -Status 'Skipped' -Detail $detail
        $providerSummary.Add([PSCustomObject]@{ Provider = $providerName; Status = 'Skipped'; Items = 0; Detail = $detail })
        continue
    }

    # ── Step 1: Check modules ────────────────────────────────────────────
    if ($cfg.Modules.Count -gt 0) {
        $modsOk = Test-ProviderModules -Modules $cfg.Modules
        if (-not $modsOk) {
            $missing = $cfg.Modules | Where-Object { -not (Get-Module -ListAvailable -Name $_ -ErrorAction SilentlyContinue) }
            Record-Test -Cmdlet "$providerName Module Check" -Endpoint 'Prerequisites' `
                -Status 'Skipped' -Detail "Missing modules: $($missing -join ', ')"
            $providerSummary.Add([PSCustomObject]@{
                Provider = $providerName; Status = 'Skipped'; Items = 0
                Detail = "Missing: $($missing -join ', ')"
            })
            Write-Host ''
            continue
        }
    }
    Record-Test -Cmdlet "$providerName Module Check" -Endpoint 'Prerequisites' -Status 'Pass'

    # ── Step 2: Load helper + provider scripts ───────────────────────────
    $helperPath   = $helperScripts[$cfg.HelperFile]
    $providerPath = $providerScripts[$cfg.ProviderFile]

    $loadOk = $true
    foreach ($p in @($helperPath, $providerPath)) {
        if ($p -and (Test-Path $p)) {
            try { . $p }
            catch {
                Record-Test -Cmdlet "$providerName Load Scripts" -Endpoint $p -Status 'Fail' -Detail $_.Exception.Message
                $loadOk = $false
            }
        }
        elseif ($p) {
            Record-Test -Cmdlet "$providerName Load Scripts" -Endpoint $p -Status 'Fail' -Detail 'File not found'
            $loadOk = $false
        }
    }
    if (-not $loadOk) {
        $providerSummary.Add([PSCustomObject]@{
            Provider = $providerName; Status = 'Failed'; Items = 0; Detail = 'Script load error'
        })
        Write-Host ''
        continue
    }
    Record-Test -Cmdlet "$providerName Load Scripts" -Endpoint 'Discovery' -Status 'Pass'

    # ── Step 3: Resolve credentials ──────────────────────────────────────
    $cred = Resolve-ProviderCredential -ProviderName $providerName `
        -VaultName $cfg.VaultName `
        -CredType $cfg.CredType `
        -AllowPrompt (-not $NonInteractive)

    if (-not $cred) {
        Record-Test -Cmdlet "$providerName Credentials" -Endpoint 'Vault' `
            -Status 'Skipped' -Detail 'No credential available'
        $providerSummary.Add([PSCustomObject]@{
            Provider = $providerName; Status = 'Skipped'; Items = 0; Detail = 'No credential'
        })
        Write-Host ''
        continue
    }
    Record-Test -Cmdlet "$providerName Credentials" -Endpoint 'Vault' -Status 'Pass'

    # ── Step 4: Run discovery ────────────────────────────────────────────
    $plan = $null
    $discoveryParams = @{
        ProviderName = $providerName
        Target       = $cfg.Targets
    }
    if ($cfg.Port)     { $discoveryParams.ApiPort     = $cfg.Port }
    if ($cfg.Protocol) { $discoveryParams.ApiProtocol = $cfg.Protocol }

    # Provider-specific credential passing
    switch ($providerName) {
        'Fortinet' {
            $discoveryParams.Credential = @{ ApiToken = $cred }
        }
        'LoadMaster' {
            if ($LoadMasterAuthMethod -eq 'Password') {
                $discoveryParams.Credential = @{ UserName = $cred.UserName; Password = $cred.Password }
            }
            else {
                $discoveryParams.Credential = @{ ApiKey = $cred }
            }
        }
        'F5' {
            $f5Cred = $cred
            if ($cred -is [string] -and $cred -match '\|') {
                $parts = $cred -split '\|', 2
                $secPwd = ConvertTo-SecureString $parts[1] -AsPlainText -Force
                $f5Cred = [PSCredential]::new($parts[0], $secPwd)
            }
            $discoveryParams.Credential = @{
                Username     = $f5Cred.UserName
                Password     = $f5Cred.GetNetworkCredential().Password
                PSCredential = $f5Cred
            }
        }
        { $_ -in 'WindowsAttributes', 'WindowsDiskIO' } {
            # Windows providers use WMI — pass PSCredential directly
            $winCred = $cred
            if ($cred -is [string] -and $cred -match '\|') {
                $parts = $cred -split '\|', 2
                $secPwd = ConvertTo-SecureString $parts[1] -AsPlainText -Force
                $winCred = [PSCredential]::new($parts[0], $secPwd)
            }
            $discoveryParams.Credential = @{
                Username     = $winCred.UserName
                Password     = $winCred.GetNetworkCredential().Password
                PSCredential = $winCred
            }
        }
    }

    $script:currentPlan = $null
    Invoke-Test -Cmdlet "$providerName Discovery" -Endpoint ($cfg.Targets -join ', ') -Test {
        $script:currentPlan = Invoke-Discovery @discoveryParams
        if (-not $script:currentPlan -or $script:currentPlan.Count -eq 0) {
            throw "No items discovered"
        }
    }
    $plan = $script:currentPlan

    if (-not $plan -or $plan.Count -eq 0) {
        $providerSummary.Add([PSCustomObject]@{
            Provider = $providerName; Status = 'Failed'; Items = 0; Detail = 'No items discovered'
        })
        Write-Host ''
        continue
    }

    $activeCount = @($plan | Where-Object { $_.ItemType -eq 'ActiveMonitor' }).Count
    $perfCount   = @($plan | Where-Object { $_.ItemType -eq 'PerformanceMonitor' }).Count
    Write-Host "  Discovered $($plan.Count) items ($activeCount active, $perfCount perf)" -ForegroundColor Green

    # Add to master plan
    foreach ($item in $plan) { $masterPlan.Add($item) }

    # ── Step 5: Export plan (JSON + CSV) ─────────────────────────────────
    $planJsonPath = Join-Path $OutputPath "${providerName}-plan-${runId}.json"
    $planCsvPath  = Join-Path $OutputPath "${providerName}-plan-${runId}.csv"

    Invoke-Test -Cmdlet "$providerName Export JSON" -Endpoint $planJsonPath -Test {
        $plan | Export-DiscoveryPlan -Format JSON -Path $planJsonPath -IncludeParams
    }
    Invoke-Test -Cmdlet "$providerName Export CSV" -Endpoint $planCsvPath -Test {
        $plan | Export-DiscoveryPlan -Format CSV -Path $planCsvPath
    }

    # ── Step 6: Generate dashboard ───────────────────────────────────────
    if (-not $SkipDashboard -and $cfg.DashboardFunc) {
        $dashPath = Join-Path $OutputPath $cfg.DashboardFile
        $dashFunc = $cfg.DashboardFunc

        Invoke-Test -Cmdlet "$providerName Dashboard" -Endpoint $dashPath -Test {
            if ($dashFunc -in @('Export-DynamicDashboardHtml', 'Export-LoadMasterDashboardHtml')) {
                $dynamicDashboard = Join-Path $helpersRoot 'reports\Export-DynamicDashboardHtml.ps1'
                if (-not (Test-Path -LiteralPath $dynamicDashboard)) { throw "Dashboard generator not found: $dynamicDashboard" }
                . $dynamicDashboard
            }
            if (-not (Get-Command -Name $dashFunc -ErrorAction SilentlyContinue)) {
                throw "Dashboard function '$dashFunc' not available"
            }

            # Build dashboard data from the plan's device attributes
            $dashData = @()
            $deviceGroups = $plan | Group-Object -Property DeviceName

            foreach ($group in $deviceGroups) {
                $first = $group.Group[0]
                $attrs = $first.Attributes
                if (-not $attrs) { $attrs = @{} }

                # Generic row — providers with custom dashboard funcs may need specific shapes
                $row = [PSCustomObject]@{
                    DeviceName     = $first.DeviceName
                    DeviceIP       = $first.DeviceIP
                    Provider       = $providerName
                    ActiveMonitors = @($group.Group | Where-Object { $_.ItemType -eq 'ActiveMonitor' }).Count
                    PerfMonitors   = @($group.Group | Where-Object { $_.ItemType -eq 'PerformanceMonitor' }).Count
                    TotalItems     = $group.Group.Count
                }
                $dashData += $row
            }

            if ($dashFunc -eq 'Export-DynamicDashboardHtml') {
                & $dashFunc -Data $dashData -OutputPath $dashPath -ReportTitle "$providerName Dashboard"
            }
            elseif ($providerName -eq 'LoadMaster') {
                $lmDashParams = @{ LMHost = $cfg.Targets[0]; LMPort = $cfg.Port; OutputPath = $dashPath; Title = "$providerName Dashboard" }
                if ($LoadMasterAuthMethod -eq 'Password') { $lmDashParams.Credential = $cred }
                else { $lmDashParams.ApiKey = $cred }
                & $dashFunc @lmDashParams
            }
            else {
                & $dashFunc -DashboardData $dashData -OutputPath $dashPath -ReportTitle "$providerName Dashboard"
            }
        }
    }
    elseif ($SkipDashboard) {
        Record-Test -Cmdlet "$providerName Dashboard" -Endpoint '(skipped)' -Status 'Skipped' -Detail '-SkipDashboard'
    }
    else {
        Record-Test -Cmdlet "$providerName Dashboard" -Endpoint '(none)' -Status 'Skipped' -Detail 'No dashboard function'
    }

    $providerSummary.Add([PSCustomObject]@{
        Provider = $providerName; Status = 'OK'; Items = $plan.Count
        Detail = "$activeCount active, $perfCount perf"
    })

    Write-Host ''
}
# endregion

# ============================================================================
# region  Master Plan Export
# ============================================================================
Write-Host '--- Master Plan ---' -ForegroundColor Cyan

if ($masterPlan.Count -gt 0) {
    $masterJsonPath = Join-Path $OutputPath "MasterPlan-${runId}.json"
    $masterCsvPath  = Join-Path $OutputPath "MasterPlan-${runId}.csv"

    Invoke-Test -Cmdlet 'Master Plan JSON' -Endpoint $masterJsonPath -Test {
        @($masterPlan) | Export-DiscoveryPlan -Format JSON -Path $masterJsonPath -IncludeParams
    }
    Invoke-Test -Cmdlet 'Master Plan CSV' -Endpoint $masterCsvPath -Test {
        @($masterPlan) | Export-DiscoveryPlan -Format CSV -Path $masterCsvPath
    }

    Write-Host ''
    Write-Host "  Total discovered items: $($masterPlan.Count)" -ForegroundColor Green

    # Quick WUG monitor summary
    $monitorSummary = $masterPlan | Group-Object -Property { "$($_.ProviderName)/$($_.ItemType)" } |
        Sort-Object Name |
        ForEach-Object {
            [PSCustomObject]@{
                Category = $_.Name
                Count    = $_.Count
            }
        }
    Write-Host ''
    Write-Host '  WUG Monitor Blueprint:' -ForegroundColor Cyan
    foreach ($s in $monitorSummary) {
        Write-Host "    $($s.Category): $($s.Count)" -ForegroundColor White
    }
}
else {
    Record-Test -Cmdlet 'Master Plan' -Endpoint '(empty)' -Status 'Skipped' -Detail 'No items discovered'
}
# endregion

# ============================================================================
# region  Provider Summary Table
# ============================================================================
Write-Host ''
Write-Host '--- Provider Summary ---' -ForegroundColor Cyan
$providerSummary | Format-Table -AutoSize
# endregion

# ============================================================================
# region  HTML Test Report
# ============================================================================
$templatePath = Join-Path $scriptDir 'Test-Dashboard-Template.html'
$reportPath   = Join-Path $OutputPath "DiscoveryRunner-Report-${runId}.html"

$exported = Export-TestResultsHtml -TestResults $script:TestResults `
    -OutputPath $reportPath `
    -TemplatePath $templatePath `
    -ReportTitle "Discovery Runner — $timestamp"

if ($exported) {
    Write-Host "Test report: $reportPath" -ForegroundColor Green
}
# endregion

# ============================================================================
# region  Final Summary
# ============================================================================
$pass    = @($script:TestResults | Where-Object { $_.Status -eq 'Pass' }).Count
$fail    = @($script:TestResults | Where-Object { $_.Status -eq 'Fail' }).Count
$skipped = @($script:TestResults | Where-Object { $_.Status -eq 'Skipped' }).Count

Write-Host ''
Write-Host '  ============================================================' -ForegroundColor DarkCyan
Write-Host '   Discovery Runner Complete' -ForegroundColor Cyan
Write-Host "   Pass: $pass  |  Fail: $fail  |  Skipped: $skipped" -ForegroundColor $(if ($fail -gt 0) { 'Red' } else { 'Green' })
Write-Host "   Master plan items: $($masterPlan.Count)" -ForegroundColor White
Write-Host "   Output: $OutputPath" -ForegroundColor White
Write-Host '  ============================================================' -ForegroundColor DarkCyan
Write-Host ''
if ($fail -gt 0) { throw "Discovery runner failed $fail check(s). See the report in $OutputPath." }
# endregion

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDGVtiA/xTpF9W1
# Bjw2WQ0I8J5ZDb52DcWszwdGzM8PgaCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCAl
# bMQSe2cusMD/fq6qqRPsL1COcXJ77TrQroDoEIfv/TANBgkqhkiG9w0BAQEFAASC
# AgA7YwVR+RZn2GoyOdgF21XukF3GO6Zt1ybXSTGKMUwHFvI2SKuyl4IyT2rFItTk
# v9nsyL4yOjLv/mvbWYOEs1KzlHSm5TCUSFfBTD6X0NRN28e4JQnsC1yTHcN/bm5r
# qkzViERRVDdnXQLsQfyVsQjQhnSLpefzwZoZgV1bbustdQEuzdTQ9Mny47++rc8G
# Fcr5VfhBhbRhhGtp3bPa/5WXFSutB+KydDWsvuUwJADu5jyFFmGRHaRYcUL6dhtZ
# sCutLEemXNeDq4XVJ/B2tTOjSSSvuYstKjVz34nDK2WJ4pnNvst7g7w2oTedmZ2t
# /kuEgFeG2f9D+HCvmqt1Gmix4T7s8XeXdet2Oq1s6eiM5IbK+uIW1GGxRQirgCa/
# 1SjMy5VXrY67xwKo5TRrEAmfVrXNyk+JNrKJHnzIr2DsQB3Xvd0osVDHB/ECyuWz
# s4Z8XQp5erVz/XKpjc/Cv8Ttt++Wx8sWJvPBhbGgLe9oVuF+pgpkWKiZgBeEvKoc
# zcT5y+2PbeoiFed44F4nvZlSV6Ssw7Go8kYZ/xTVarQEjKJ4g9zkWJfjA46isIb2
# PciaNVQzJIanackBfIQX5e6SDfeEzXdyfhEl4T/hSIgMYxhI9+1fbxCgTcLe9wq3
# N06g2aFydvyTLWN8A4dFUfMSqe0mGSOToDHz5wK47BZuTqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTExNjAyMTRaMC8GCSqGSIb3DQEJBDEiBCA5lppPEuVt
# KUVcDNpswKoXlMksD2U4/ePUMaWJaQhmWTANBgkqhkiG9w0BAQEFAASCAgCRymxn
# HWOT+FINQHmwPfoUV4VsFX4bkgCknhQTACkEdyirc4/7Yje7YkIrFlBcW5nD/IHt
# q3kygGptq7G7jHHvU/LMSLA6H7jibzMBydzXxYRz8QbuXDPIxyIrvRT0RA7wLm3j
# 0y7eKA7ww1Boz1RTbCYrVJ8I5JydkX1GMt+4qoBPyaxaho0HTSnWkRgUChpZebtj
# WNhPk7snKh2LS4PODaWFfsCUfLNcip9ihHrq4Bo5jGyg39OSEJoG5JJUB8zMKc8G
# pBGtZ5xHzjfhenYjybksz1lrfPvSL8j4fM8XHvHG57XqNdoAMCy5igD7mbX3oFGL
# 66E6SUM2ly6R8witUjMylDYGZ8xLuZ5fzgkWh/fHlfFwIW1VoTCuJM90Jm22a7Vs
# 8GzpSsHNE+pbv06YNUXrxsGM9K2jGJ0EtSNf9ieJs83//SMrQH4aHrFsl8nxLhNA
# 9mboz0f63WJgMPXCSgQgtuq6b4uB08Xa2zh4asZLn2BJiVRplINcivHvTO55czwl
# TK10EkI5HmXIvsh4A6+Uo52pWT+gPFqJvptUfo9cSCes3Zy9832wCq/Zah5Ad68T
# vXULq9pOGzMYewP2yk2SQo8++Eq1SQhEIoKmQMajGhFTI76sEzQ+ZB5EO7XRM7ro
# pV5IkXQCtARbhNNVDmVBxvGl/LvobiEIVJNFRg==
# SIG # End signature block
