<#
.SYNOPSIS
    Registers Windows Scheduled Tasks for automated discovery execution.

.DESCRIPTION
    Creates Windows Scheduled Tasks that run Setup-*-Discovery.ps1 scripts
    (or Invoke-WUGDiscoveryRunner.ps1) on a recurring schedule, fully
    non-interactive using DPAPI vault credentials.

    NOTE: For first-time setup, use Start-WUGDiscoverySetup.ps1 instead.
    That interactive wizard handles provider selection, credential configuration,
    test runs, and calls this script automatically to register scheduled tasks.
    Use this script directly only for advanced scenarios or automation.

    IMPORTANT -- DPAPI Constraint:
      The scheduled task MUST run as the same Windows user account that
      originally populated the DPAPI credential vault (interactively).
      The task must also run on the same machine. DPAPI encryption is
      tied to the user profile + machine key.

    Typical Workflow:
      1. Run Start-WUGDiscoverySetup.ps1 (recommended) OR
         Run Setup-*-Discovery.ps1 interactively once to populate the vault
      2. Run this script to register the scheduled task
      3. The task fires on schedule, reads vault creds, runs discovery silently

    Three Modes:
      - Provider   : Register a task for a single Setup-*-Discovery.ps1
      - Runner     : Register a task for Invoke-WUGDiscoveryRunner.ps1 (all providers)
      - WUGAction  : (Info only) Prints instructions for WUG Action Policy setup

.PARAMETER Mode
    'Provider' to schedule a single provider script.
    'Runner'   to schedule the full discovery runner.
    'WUGAction' to display WUG Action Policy setup instructions.

.PARAMETER Provider
    Which provider to schedule. Required when Mode = 'Provider'.
    Valid: any Setup-*-Discovery.ps1 provider listed in the ValidateSet.

.PARAMETER Action
    What the discovery script should do.
    Provider-specific options include Azure TestCredential and CiscoWLC ExportToWUG.
    Default: Dashboard.

.PARAMETER ApproveTemporaryCredentialTest
    Approve recurring creation and deletion of a temporary WUG credential by Azure TestCredential.

.PARAMETER ApproveWLCExport
    Approve recurring WUG device changes from CiscoWLC ExportToWUG.

.PARAMETER Target
    Target host(s)/region(s) to pass to the provider.
    Required for most providers when Mode = 'Provider'.

.PARAMETER ApiPort
    Provider API port for Docker, F5, Fortinet, LoadMaster, Nutanix,
    Proxmox, Redfish, UniFi, or VMware in Provider mode.

.PARAMETER LoadMasterApiPort
    LoadMaster API port for WUG push or reconciliation. Default: 443.
.PARAMETER WUGRestCredentialId
    Existing WUG REST credential IDs in LoadMaster target order for push or reconciliation.

.PARAMETER TaskName
    Windows Task Scheduler task name. Auto-generated if omitted.
    Example: 'DiscoverySync-Proxmox'

.PARAMETER TriggerType
    Schedule frequency: Daily, Hourly, AtStartup, Once.
    Default: Daily.

.PARAMETER TimeOfDay
    Time to run (HH:mm format). Default: '02:00' (2 AM).

.PARAMETER RepeatIntervalMinutes
    For 'Hourly' trigger: repeat interval in minutes.
    Default: 60.

.PARAMETER WUGServer
    WhatsUp Gold server address (passed through to the discovery script).

.PARAMETER RunnerProviders
    When Mode = 'Runner', which providers to include.
    Example: -RunnerProviders Proxmox,HyperV
    Default: all providers.
.PARAMETER AzureTarget
    Azure tenant ID for runner reporting or strict WUG push.
.PARAMETER AzureSubscriptionFilter
    Optional subscription ID or name for Azure Provider or Runner mode.
.PARAMETER AzureWUGRestCredentialId
    Existing WUG OAuth2 REST credential ID for an explicit strict Azure runner push.
.PARAMETER AzureConfirmSubscriptionVisibility
    Confirm that the selected service principal can see the complete selected subscription.
.PARAMETER GCPTarget
    GCP project IDs for runner reporting or push.
.PARAMETER GCPWUGRestCredentialId
    Existing WUG OAuth2 REST credential ID for an explicit GCP runner push.
.PARAMETER OCITarget
    OCI tenancy OCID for runner reporting; OCI runner push is not supported.
.PARAMETER OCIRegion
    Optional OCI region override for runner reporting.

.PARAMETER PushToWUG
    Opt in to runner WUG push for explicitly selected AWS, Certificates, CiscoWLC,
    ConfigDrift, CUCM, Docker, F5, Fortinet, HyperV, Linux, MSCluster, MSSQL,
    NetworkNeighbors, NvidiaSmi, Nutanix, Redfish, UniFi, VMware, WindowsAttributes
    and/or WindowsDiskIO.

.PARAMETER RequiredVpnTunnels
    Fortinet active IPsec tunnel names that must be present.
.PARAMETER RequiredHaMembers
    Fortinet HA member hostnames that must be present.
.PARAMETER RequiredLicenseStatuses
    Fortinet license paths and expected statuses, e.g. 'forticare.support.enhanced=licensed'.

.PARAMETER CiscoWLCTarget
    Cisco WLC targets for Runner mode.
.PARAMETER CUCMTarget
    CUCM targets for Runner mode.
.PARAMETER DockerTarget
    Docker Engine targets for Runner mode.
.PARAMETER DockerApiPort
    Docker Engine HTTP API port for Runner mode. Default: 2375.
.PARAMETER F5ApiPort
    F5 API port for Runner mode.
.PARAMETER FortinetApiPort
    FortiGate API port for Runner mode.
.PARAMETER NutanixApiPort
    Nutanix API port for Runner mode.
.PARAMETER ProxmoxApiPort
    Proxmox API port for Runner mode.
.PARAMETER ProxmoxPinnedCertificateSha256
    Verified SHA-256 leaf certificate fingerprint for Proxmox token discovery.
.PARAMETER ProxmoxWUGRestCredentialId
    Existing WUG Basic REST credential ID for a Proxmox runner push.
.PARAMETER RedfishApiPort
    Redfish API port for Runner mode.
.PARAMETER UniFiApiPort
    UniFi API port for Runner mode.
.PARAMETER VMwareApiPort
    VMware API port for Runner mode.
.PARAMETER F5Target
    F5 targets for Runner mode.
.PARAMETER FortinetTarget
    FortiGate targets for Runner mode.
.PARAMETER HyperVTarget
    Hyper-V host for Runner reporting or opt-in WUG push.
.PARAMETER LoadMasterTarget
    LoadMaster host for Runner reporting.
.PARAMETER LoadMasterAuthMethod
    Runner LoadMaster vault authentication: ApiKey (default) or Password.
.PARAMETER LoadMasterWUGRestCredentialId
    Existing WUG REST credential ID for an explicit password-authenticated LoadMaster runner push.
.PARAMETER NutanixTarget
    Nutanix host for Runner reporting.
.PARAMETER ProxmoxTarget
    Proxmox host for Runner reporting.
.PARAMETER VMwareTarget
    VMware server for Runner reporting.
.PARAMETER WindowsAttributesTarget
    Windows hosts for Runner attribute reporting.
.PARAMETER WindowsDiskIOTarget
    Windows hosts for Runner disk reporting.
.PARAMETER MSSQLTarget
    SQL Server targets for Runner mode.
.PARAMETER NvidiaSmiTarget
    NVIDIA GPU host targets for Runner mode.
.PARAMETER CertificatesTarget
    TLS endpoint targets for Runner mode.
.PARAMETER ConfigDriftTarget
    Configuration drift targets for Runner mode.
.PARAMETER ConfigDriftProfile
    Configuration drift vendor profile for Provider or Runner mode.
.PARAMETER ConfigDriftCommand
    Configuration collection commands, required for linux and generic profiles.
.PARAMETER ConfigDriftPolicyPack
    Configuration drift policy packs.
.PARAMETER ConfigDriftStorePath
    Configuration drift baseline store directory.
.PARAMETER LinuxTarget
    Linux host targets for Runner mode.
.PARAMETER MSClusterTarget
    Windows cluster seed targets for Runner mode.
.PARAMETER NetworkNeighborsTarget
    Network device targets for Runner mode.
.PARAMETER SnmpProfile
    Shared SNMP vault entry name for Cisco WLC, CUCM and Network Neighbors.
.PARAMETER RedfishTarget
    Redfish BMC targets for Runner mode.
.PARAMETER UniFiTarget
    UniFi console targets for Runner mode.
.PARAMETER UniFiMaxDevicesPerSite
    Maximum UniFi devices per site for monitor planning in Provider or Runner mode.

.PARAMETER IncludeProtect
    Include UniFi Protect devices in a scheduled UniFi discovery.

.PARAMETER UseSeparateProtectKey
    Resolve a separate UniFi Protect vault key. Requires -IncludeProtect.

.PARAMETER AllowApiKeyInMonitorLibrary
    Explicitly acknowledge that a UniFi WUG push stores API keys in monitor
    custom headers. Required for scheduled UniFi pushes.

.PARAMETER AuthMethod
    Authentication method to pass through to the provider script.
    Currently used by Proxmox: 'Token' (API token) or 'Password' (username+password).
    Default: not specified (provider's own default is used).

.PARAMETER OutputPath
    Output directory for Runner mode. Default: $env:TEMP\DiscoveryRunner.

.PARAMETER TaskFolder
    Task Scheduler folder to create the task in. Default: '\WhatsUpGoldPS'.

.PARAMETER RunNow
    After registering the task, immediately execute the discovery in the
    current console so you can see output and verify it works. The task
    is still registered for future scheduled runs.

.PARAMETER UsePowerShellCore
    Run an OCI-only provider or runner task with PowerShell 7 instead of Windows PowerShell.

.PARAMETER Show
    List all existing WhatsUpGoldPS scheduled tasks and exit.

.PARAMETER Remove
    Remove an existing scheduled task by name and exit.

.EXAMPLE
    .\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Proxmox `
        -Target '192.168.1.30' -Action Dashboard -RunNow

    Registers the task AND runs it immediately — you see all output live.

.EXAMPLE
    .\Register-DiscoveryScheduledTask.ps1 -Mode Provider -Provider Proxmox `
        -Target '192.168.1.30' -Action Dashboard -TriggerType Daily -TimeOfDay '03:00'

    Registers a daily 3 AM task that discovers Proxmox and generates a dashboard.

.EXAMPLE
    .\Register-DiscoveryScheduledTask.ps1 -Mode Runner -TriggerType Hourly `
        -RepeatIntervalMinutes 120 -RunnerProviders Proxmox,HyperV,VMware

    Runs the full discovery runner every 2 hours for 3 providers.

.EXAMPLE
    .\Register-DiscoveryScheduledTask.ps1 -Mode WUGAction

    Prints step-by-step instructions for setting up a WUG Recurring Action
    (Active Script Monitor or "Execute Program" Action Policy).

.EXAMPLE
    .\Register-DiscoveryScheduledTask.ps1 -Show

    Lists all scheduled tasks under the \WhatsUpGoldPS folder.

.EXAMPLE
    .\Register-DiscoveryScheduledTask.ps1 -Remove 'DiscoverySync-Proxmox'

    Removes the named scheduled task.

.NOTES
    Author  : jason@wug.ninja
    Created : 2025-07-14
    Requires: PowerShell 5.1+, Administrator rights for task registration
#>
[CmdletBinding(DefaultParameterSetName = 'Register')]
param(
    [Parameter(ParameterSetName = 'Register', Mandatory)]
    [ValidateSet('Provider', 'Runner', 'WUGAction')]
    [string]$Mode,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateSet('AWS', 'Azure', 'Bigleaf', 'Certificates', 'CiscoWLC', 'ConfigDrift', 'CUCM', 'Docker', 'F5', 'Fortinet', 'GCP', 'HyperV', 'Linux', 'LoadMaster', 'MSCluster', 'MSSQL', 'NetworkNeighbors', 'Nutanix', 'NvidiaSmi', 'OCI', 'Proxmox', 'Redfish', 'UniFi', 'VMware', 'WindowsAttributes', 'WindowsDiskIO')]
    [string]$Provider,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateSet('PushToWUG', 'ExportJSON', 'ExportCSV', 'Dashboard', 'DashboardAndPush', 'ShowTable', 'MetricsDashboard', 'TestCredential', 'ExportToWUG', 'Validate', 'PlanWUGDevices', 'MatchWUGDevices', 'ReconcileHealth', 'None')]
    [string]$Action = 'Dashboard',

    [Parameter(ParameterSetName = 'Register')]
    [switch]$ApproveTemporaryCredentialTest,

    [Parameter(ParameterSetName = 'Register')]
    [switch]$ApproveWLCExport,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$Target,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)]
    [int]$ApiPort,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 2147483647)]
    [int]$UniFiMaxDevicesPerSite,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)]
    [int]$LoadMasterApiPort = 443,

    [Parameter(ParameterSetName = 'Register')]
    [int[]]$WUGRestCredentialId,

    [Parameter(ParameterSetName = 'Register')]
    [string]$TaskName,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateSet('Daily', 'Hourly', 'AtStartup', 'Once')]
    [string]$TriggerType = 'Daily',

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^\d{1,2}:\d{2}$')]
    [string]$TimeOfDay = '02:00',

    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(5, 1440)]
    [int]$RepeatIntervalMinutes = 60,

    [Parameter(ParameterSetName = 'Register')]
    [string]$WUGServer,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateSet('AWS', 'Azure', 'Bigleaf', 'Certificates', 'CiscoWLC', 'ConfigDrift', 'CUCM', 'Docker', 'F5', 'Fortinet', 'GCP', 'HyperV', 'Linux', 'LoadMaster', 'MSCluster', 'MSSQL', 'NetworkNeighbors', 'Nutanix', 'NvidiaSmi', 'OCI', 'Proxmox', 'Redfish', 'UniFi', 'VMware', 'WindowsAttributes', 'WindowsDiskIO')]
    [string[]]$RunnerProviders,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string[]]$AWSRegion,

    [Parameter(ParameterSetName = 'Register')]
    [switch]$AWSIncludeCostAndQuota,
    [Parameter(ParameterSetName = 'Register')]
    [string]$AWSCostReportPath,
    [Parameter(ParameterSetName = 'Register')]
    [hashtable]$AWSUnitPrice,
    [Parameter(ParameterSetName = 'Register')]
    [switch]$AzureIncludeCostAndQuota,
    [Parameter(ParameterSetName = 'Register')]
    [string[]]$AzureQuotaLocation,
    [Parameter(ParameterSetName = 'Register')]
    [string]$AzureCostReportPath,
    [Parameter(ParameterSetName = 'Register')]
    [hashtable]$AzureUnitPrice,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateSet('PT1H', 'PT6H', 'PT12H', 'P1D', 'P7D')]
    [string]$AzureMetricsTimespan,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(0, 2147483647)]
    [int]$AzureMaxPerformanceMonitorsPerDevice,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$AzureTarget,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$AzureSubscriptionFilter,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 2147483647)]
    [int]$AzureWUGRestCredentialId,

    [Parameter(ParameterSetName = 'Register')]
    [switch]$AzureConfirmSubscriptionVisibility,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$CiscoWLCTarget,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$CertificatesTarget,

    [Parameter(ParameterSetName = 'Register')]
    [switch]$CertificatesUseWUGDevices,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)]
    [int[]]$CertificatesPorts,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(500, 60000)]
    [int]$CertificatesConnectTimeoutMs,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 3650)]
    [int]$CertificatesWarningDays,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 3650)]
    [int]$CertificatesCriticalDays,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 3650)]
    [int]$CertificatesAlertDays,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$ConfigDriftTarget,
    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[\w\-\.]+$')]
    [string]$ConfigDriftSshCredentialName,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)]
    [int]$ConfigDriftSshPort,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(5, 600)]
    [int]$ConfigDriftTimeoutSeconds,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateScript({ try { $null = [regex]::new($_); $true } catch { throw "Invalid ConfigDrift ignore regex: $($_.Exception.Message)" } })]
    [string[]]$ConfigDriftIgnorePattern,
    [Parameter(ParameterSetName = 'Register')]
    [switch]$ConfigDriftUseGolden,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateSet('cisco-ios', 'cisco-nxos', 'cisco-asa', 'linux', 'generic')]
    [string]$ConfigDriftProfile,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateNotNullOrEmpty()]
    [string]$ConfigDriftFromWUGGroup,
    [Parameter(ParameterSetName = 'Register')]
    [switch]$ConfigDriftUpdateBaseline,
    [Parameter(ParameterSetName = 'Register')]
    [switch]$ConfigDriftApproveBaseline,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateNotNullOrEmpty()]
    [string[]]$ConfigDriftCommand,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateSet('cisco-hardening', 'cisco-snmp', 'linux-ssh')]
    [string[]]$ConfigDriftPolicyPack,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateNotNullOrEmpty()]
    [string]$ConfigDriftStorePath,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$CUCMTarget,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$DockerTarget,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)]
    [int]$DockerApiPort = 2375,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)] [int]$F5ApiPort,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)] [int]$FortinetApiPort,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)] [int]$NutanixApiPort,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)] [int]$ProxmoxApiPort,
    [ValidatePattern('^[0-9a-fA-F]{64}$')] [string]$ProxmoxPinnedCertificateSha256,
    [ValidateRange(1, 2147483647)] [int]$ProxmoxWUGRestCredentialId,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)] [int]$RedfishApiPort,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)] [int]$UniFiApiPort,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)] [int]$VMwareApiPort,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$F5Target,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$FortinetTarget,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$GCPTarget,

    [ValidateRange(1, 2147483647)]
    [int]$GCPWUGRestCredentialId,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$HyperVTarget,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$LoadMasterTarget,
    [ValidateSet('ApiKey', 'Password')]
    [string]$LoadMasterAuthMethod,

    [ValidateRange(1, 2147483647)]
    [int]$LoadMasterWUGRestCredentialId,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$NutanixTarget,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$OCITarget,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$OCIRegion,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$ProxmoxTarget,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string]$VMwareTarget,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$WindowsAttributesTarget,
    [Parameter(ParameterSetName = 'Register')]
    [string[]]$WindowsAttributesIncludeAttribute,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$WindowsDiskIOTarget,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateSet('Physical', 'Logical')]
    [string]$WindowsDiskIODiskType,
    [Parameter(ParameterSetName = 'Register')]
    [string[]]$WindowsDiskIOIncludeCounter,
    [Parameter(ParameterSetName = 'Register')]
    [string[]]$WindowsDiskIOExcludeInstance,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$MSSQLTarget,
    [Parameter(ParameterSetName = 'Register')]
    [string[]]$MSSQLExcludeDatabase,
    [Parameter(ParameterSetName = 'Register')]
    [string[]]$MSSQLExcludeInstance,
    [Parameter(ParameterSetName = 'Register')]
    [string[]]$MSSQLIncludeCounter,
    [Parameter(ParameterSetName = 'Register')]
    [string[]]$MSSQLIncludeInstanceCounter,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$NvidiaSmiTarget,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$LinuxTarget,
    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[\w\-\.]+$')]
    [string]$LinuxSshCredentialName,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)]
    [int]$LinuxSshPort,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(5, 600)]
    [int]$LinuxTimeoutSeconds,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 100)]
    [int]$LinuxDiskWarnPercent,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 100)]
    [int]$LinuxDiskFailPercent,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 3650)]
    [int]$LinuxPatchWarnDays,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 3650)]
    [int]$LinuxPatchFailDays,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)]
    [int[]]$LinuxAllowedPort,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$MSClusterTarget,
    [Parameter(ParameterSetName = 'Register')]
    [string[]]$MSClusterCounterClass,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(0, 5000)]
    [int]$MSClusterMaxPerfMonitorsPerNode,
    [Parameter(ParameterSetName = 'Register')]
    [switch]$MSClusterIncludeClusterPerformanceCounters,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$NetworkNeighborsTarget,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateSet('BGP', 'EIGRP', 'CDP', 'LLDP')]
    [string[]]$NetworkNeighborsProtocols,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 65535)]
    [int]$NetworkNeighborsSnmpPort,
    [Parameter(ParameterSetName = 'Register')]
    [switch]$NetworkNeighborsUseSsh,
    [Parameter(ParameterSetName = 'Register')]
    [string]$NetworkNeighborsSshCredentialName,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$RedfishTarget,
    [Parameter(ParameterSetName = 'Register')]
    [switch]$RedfishNoDeepWalk,
    [Parameter(ParameterSetName = 'Register')]
    [ValidateRange(1, 2147483647)]
    [int]$RedfishWalkMaxResources,

    [Parameter(ParameterSetName = 'Register')]
    [string[]]$UniFiTarget,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$RequiredVpnTunnels,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^,;\r\n]+$')]
    [string[]]$RequiredHaMembers,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[^=,;\r\n]+=[^=,;\r\n]+$')]
    [string[]]$RequiredLicenseStatuses,

    [Parameter(ParameterSetName = 'Register')]
    [string]$OutputPath,

    [Parameter(ParameterSetName = 'Register')]
    [switch]$IncludeProtect,

    [Parameter(ParameterSetName = 'Register')]
    [switch]$UseSeparateProtectKey,

    [Parameter(ParameterSetName = 'Register')]
    [switch]$AllowApiKeyInMonitorLibrary,

    [Parameter(ParameterSetName = 'Register')]
    [switch]$PushToWUG,

    [Parameter(ParameterSetName = 'Register')]
    [ValidateSet('Token', 'Password', 'ApiKey', 'SnmpV1', 'SnmpV2', 'SnmpV3')]
    [string]$AuthMethod,

    [Parameter(ParameterSetName = 'Register')]
    [ValidatePattern('^[\w\-\.]+$')]
    [string]$SnmpProfile,

    [Parameter(ParameterSetName = 'Register')]
    [string]$TaskFolder = '\WhatsUpGoldPS',

    [Parameter(ParameterSetName = 'Register')]
    [switch]$RunNow,

    [Parameter(ParameterSetName = 'Register')]
    [switch]$UsePowerShellCore,

    # Populate and use the LocalMachine DPAPI vault so the task can run as
    # SYSTEM with no user logged in. Walks you through credential entry first.
    [Parameter(ParameterSetName = 'Register')]
    [switch]$UseSystemVault,

    # Skip the interactive vault population step. Use this when you have
    # already populated the vault (e.g. via Initialize-WUGDiscoveryVault.ps1)
    # and only want to register the task.
    [Parameter(ParameterSetName = 'Register')]
    [switch]$SkipVaultPopulate,

    # PowerShell execution policy passed to the scheduled task's powershell.exe.
    # Default: Bypass (works on most systems).
    # Use RemoteSigned if your environment blocks Bypass via Group Policy
    # (scripts in Program Files are local and satisfy RemoteSigned).
    [Parameter(ParameterSetName = 'Register')]
    [ValidateSet('Bypass', 'RemoteSigned', 'Unrestricted', 'AllSigned')]
    [string]$ExecutionPolicy = 'RemoteSigned',

    # Use a plain-text wrapper .ps1 file instead of -EncodedCommand.
    # Some endpoint security products (TrendMicro, CrowdStrike, etc.) block
    # -EncodedCommand by default. This switch writes the task wrapper to a
    # .ps1 file in the output/logs directory and invokes it with -File.
    [Parameter(ParameterSetName = 'Register')]
    [Alias('NoEncodedCommand')]
    [switch]$UseEncodedCommand,

    [Parameter(ParameterSetName = 'Show')]
    [switch]$Show,

    [Parameter(ParameterSetName = 'Remove')]
    [string]$Remove
)

# ============================================================================
# region  Paths
# ============================================================================
$scriptDir    = Split-Path $MyInvocation.MyCommand.Path -Parent
$discoveryDir = $scriptDir
$testDir      = Join-Path (Split-Path $scriptDir -Parent) 'test'
$runnerScript = Join-Path $testDir 'Invoke-WUGDiscoveryRunner.ps1'

$providerScripts = @{
    AWS      = Join-Path $discoveryDir 'Setup-AWS-Discovery.ps1'
    Azure    = Join-Path $discoveryDir 'Setup-Azure-Discovery.ps1'
    Bigleaf  = Join-Path $discoveryDir 'Setup-Bigleaf-Discovery.ps1'
    Certificates = Join-Path $discoveryDir 'Setup-Certificates-Discovery.ps1'
    CiscoWLC = Join-Path $discoveryDir 'Setup-CiscoWLC-Discovery.ps1'
    ConfigDrift = Join-Path $discoveryDir 'Setup-ConfigDrift-Discovery.ps1'
    CUCM     = Join-Path $discoveryDir 'Setup-CUCM-Discovery.ps1'
    Docker   = Join-Path $discoveryDir 'Setup-Docker-Discovery.ps1'
    F5       = Join-Path $discoveryDir 'Setup-F5-Discovery.ps1'
    Fortinet = Join-Path $discoveryDir 'Setup-Fortinet-Discovery.ps1'
    GCP      = Join-Path $discoveryDir 'Setup-GCP-Discovery.ps1'
    HyperV   = Join-Path $discoveryDir 'Setup-HyperV-Discovery.ps1'
    Linux    = Join-Path $discoveryDir 'Setup-Linux-Discovery.ps1'
    LoadMaster = Join-Path $discoveryDir 'Setup-LoadMaster-Discovery.ps1'
    MSCluster = Join-Path $discoveryDir 'Setup-MSCluster-Discovery.ps1'
    MSSQL    = Join-Path $discoveryDir 'Setup-MSSQL-Discovery.ps1'
    NetworkNeighbors = Join-Path $discoveryDir 'Setup-NetworkNeighbors-Discovery.ps1'
    Nutanix  = Join-Path $discoveryDir 'Setup-Nutanix-Discovery.ps1'
    NvidiaSmi = Join-Path $discoveryDir 'Setup-NvidiaSmi-Discovery.ps1'
    OCI      = Join-Path $discoveryDir 'Setup-OCI-Discovery.ps1'
    Proxmox  = Join-Path $discoveryDir 'Setup-Proxmox-Discovery.ps1'
    Redfish  = Join-Path $discoveryDir 'Setup-Redfish-Discovery.ps1'
    UniFi    = Join-Path $discoveryDir 'Setup-UniFi-Discovery.ps1'
    VMware   = Join-Path $discoveryDir 'Setup-VMware-Discovery.ps1'
    WindowsAttributes = Join-Path $discoveryDir 'Setup-WindowsAttributes-Discovery.ps1'
    WindowsDiskIO = Join-Path $discoveryDir 'Setup-WindowsDiskIO-Discovery.ps1'
}

# Restrict a directory's ACL to current user + SYSTEM + Administrators
function Set-RestrictedDirectoryAcl {
    param([string]$Path)
    try {
        $item = Get-Item $Path
        $acl = $item.GetAccessControl()
        $acl.SetAccessRuleProtection($true, $false)
        $systemRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            'NT AUTHORITY\SYSTEM', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $adminRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            'BUILTIN\Administrators', 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $userRule = New-Object System.Security.AccessControl.FileSystemAccessRule(
            [System.Security.Principal.WindowsIdentity]::GetCurrent().Name,
            'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')
        $acl.AddAccessRule($systemRule)
        $acl.AddAccessRule($adminRule)
        $acl.AddAccessRule($userRule)
        $item.SetAccessControl($acl)
    }
    catch { Write-Verbose "Could not restrict ACL on ${Path}: $_" }
}
# endregion

# ============================================================================
# region  Show — list existing tasks
# ============================================================================
if ($Show) {
    Write-Host ''
    Write-Host '  Scheduled Tasks in \WhatsUpGoldPS:' -ForegroundColor Cyan
    Write-Host '  -----------------------------------' -ForegroundColor DarkCyan
    try {
        $tasks = Get-ScheduledTask -TaskPath "$TaskFolder\" -ErrorAction Stop
        if ($tasks.Count -eq 0) {
            Write-Host '  (none)' -ForegroundColor Yellow
        }
        else {
            foreach ($t in $tasks) {
                $info = Get-ScheduledTaskInfo -TaskName $t.TaskName -TaskPath $t.TaskPath -ErrorAction SilentlyContinue
                $lastRun = if ($info.LastRunTime -and $info.LastRunTime -ne [datetime]::MinValue) {
                    $info.LastRunTime.ToString('yyyy-MM-dd HH:mm')
                } else { '(never)' }
                $nextRun = if ($info.NextRunTime -and $info.NextRunTime -ne [datetime]::MinValue) {
                    $info.NextRunTime.ToString('yyyy-MM-dd HH:mm')
                } else { '(none)' }
                Write-Host "  $($t.TaskName)" -ForegroundColor White -NoNewline
                Write-Host "  State=$($t.State)  Last=$lastRun  Next=$nextRun" -ForegroundColor Gray
            }
        }
    }
    catch {
        Write-Host '  No tasks found (folder may not exist yet).' -ForegroundColor Yellow
    }
    Write-Host ''
    return
}
# endregion

# ============================================================================
# region  Remove — delete a task
# ============================================================================
if ($Remove) {
    try {
        Unregister-ScheduledTask -TaskName $Remove -TaskPath "$TaskFolder\" -Confirm:$false -ErrorAction Stop
        Write-Host "  Removed task: $Remove" -ForegroundColor Green
    }
    catch {
        Write-Error "Failed to remove task '$Remove': $_"
    }
    return
}
# endregion

# ============================================================================
# region  WUGAction — print instructions
# ============================================================================
if ($Mode -eq 'WUGAction') {
    Write-Host ''
    Write-Host '  =================================================================' -ForegroundColor DarkCyan
    Write-Host '   Running Discovery from a WhatsUp Gold Action Policy' -ForegroundColor Cyan
    Write-Host '  =================================================================' -ForegroundColor DarkCyan
    Write-Host ''
    Write-Host '  WhatsUp Gold can execute scripts via two mechanisms:' -ForegroundColor White
    Write-Host ''
    Write-Host '  --- Option A: Active Script Monitor (Recurring) ---' -ForegroundColor Yellow
    Write-Host '  1. In WUG Console, go to Settings > Libraries > Active Script Monitors' -ForegroundColor White
    Write-Host '  2. Add a new Active Script monitor (PowerShell type)' -ForegroundColor White
    Write-Host '  3. Set the script body to:' -ForegroundColor White
    Write-Host ''
    Write-Host '     $scriptPath = "PATH\TO\Setup-Proxmox-Discovery.ps1"' -ForegroundColor Gray
    Write-Host '     & $scriptPath -Target "192.168.1.30" -Action Dashboard -NonInteractive' -ForegroundColor Gray
    Write-Host '     # Strict Proxmox push requires a pinned certificate and a WUG REST credential ID.' -ForegroundColor Gray
    Write-Host ''
    Write-Host '  4. Assign the monitor to ANY device (the WUG server itself works)' -ForegroundColor White
    Write-Host '  5. Set the polling interval to your desired frequency' -ForegroundColor White
    Write-Host '     (e.g. 3600 seconds = hourly, 86400 = daily)' -ForegroundColor White
    Write-Host ''
    Write-Host '  IMPORTANT: WUG runs script monitors under the WUG service account' -ForegroundColor Red
    Write-Host '  (usually SYSTEM or a dedicated service account). The DPAPI vault' -ForegroundColor Red
    Write-Host '  must be populated by THAT account, or use an AES vault password:' -ForegroundColor Red
    Write-Host ''
    Write-Host '    # Run as the WUG service account to populate the vault:' -ForegroundColor Gray
    Write-Host '    PsExec -s -i powershell.exe  # Opens PS as SYSTEM' -ForegroundColor Gray
    Write-Host '    .\Setup-Proxmox-Discovery.ps1  # Interactive, populates vault' -ForegroundColor Gray
    Write-Host ''
    Write-Host '    # OR use Set-DiscoveryVaultPassword to add AES layer that' -ForegroundColor Gray
    Write-Host '    # makes the vault portable across accounts (must load helpers first):' -ForegroundColor Gray
    Write-Host '    . .\DiscoveryHelpers.ps1' -ForegroundColor Gray
    Write-Host '    Set-DiscoveryVaultPassword  # Sets shared AES key' -ForegroundColor Gray
    Write-Host ''
    Write-Host '  --- Option B: Action Policy "Execute Program" (Event-driven) ---' -ForegroundColor Yellow
    Write-Host '  1. Go to Settings > Actions and Policies > Action Policies' -ForegroundColor White
    Write-Host '  2. Create or edit an Action Policy' -ForegroundColor White
    Write-Host '  3. Add action: "Execute a Program"' -ForegroundColor White
    Write-Host '  4. Program: powershell.exe' -ForegroundColor White
    Write-Host '  5. Arguments:' -ForegroundColor White
    Write-Host '     -NoProfile -ExecutionPolicy Bypass -File "PATH\TO\Setup-Proxmox-Discovery.ps1" -Target "192.168.1.30" -Action Dashboard -NonInteractive' -ForegroundColor Gray
    Write-Host ''
    Write-Host '  6. Assign this Action Policy to any monitor on any device' -ForegroundColor White
    Write-Host '  7. The discovery runs whenever that monitor transitions state' -ForegroundColor White
    Write-Host '     (best paired with a simple Ping monitor on a reliable host)' -ForegroundColor White
    Write-Host ''
    Write-Host '  --- Option C: Full Runner via Execute Program ---' -ForegroundColor Yellow
    Write-Host '  Arguments for the full multi-provider runner:' -ForegroundColor White
    Write-Host '     -NoProfile -ExecutionPolicy Bypass -File "PATH\TO\Invoke-WUGDiscoveryRunner.ps1" -NonInteractive -RunProxmox 1 -RunHyperV 1' -ForegroundColor Gray
    Write-Host ''
    Write-Host '  =================================================================' -ForegroundColor DarkCyan
    Write-Host ''
    return
}
# endregion

# ============================================================================
# region  Validation
# ============================================================================
if ($Action -in @('MetricsDashboard', 'TestCredential', 'ExportToWUG', 'Validate', 'PlanWUGDevices', 'MatchWUGDevices')) {
    $valid = $Mode -eq 'Provider' -and (
        ($Action -in @('MetricsDashboard', 'TestCredential') -and $Provider -eq 'Azure') -or
        ($Action -eq 'ExportToWUG' -and $Provider -eq 'CiscoWLC') -or
        ($Action -eq 'Validate' -and $Provider -in @('Linux', 'NvidiaSmi')) -or
        ($Action -in @('PlanWUGDevices', 'MatchWUGDevices') -and $Provider -eq 'LoadMaster'))
    if (-not $valid) { throw "Action '$Action' is not supported for the selected provider." }
}
if ($Action -eq 'TestCredential') {
    if (-not $ApproveTemporaryCredentialTest -or @($Target).Count -ne 1 -or
        $Target[0] -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or
        ($UseSystemVault -and -not $SkipVaultPopulate)) {
        throw 'Azure credential-test scheduling requires explicit approval, one tenant GUID, and an existing selected vault. Populate the system vault separately and specify -SkipVaultPopulate.'
    }
}
elseif ($ApproveTemporaryCredentialTest) { throw '-ApproveTemporaryCredentialTest requires the Azure TestCredential action.' }
if ($Action -eq 'ExportToWUG') {
    if (-not $ApproveWLCExport -or @($Target).Count -ne 1 -or
        [string]::IsNullOrWhiteSpace($Target[0]) -or [string]::IsNullOrWhiteSpace($OutputPath) -or
        ($UseSystemVault -and -not $SkipVaultPopulate)) {
        throw 'Cisco WLC export scheduling requires explicit approval, one controller, an explicit discovery output path, and an existing selected vault.'
    }
}
elseif ($ApproveWLCExport) { throw '-ApproveWLCExport requires the Cisco WLC ExportToWUG action.' }
$loadMasterWUGAction = $Mode -eq 'Provider' -and $Provider -eq 'LoadMaster' -and
    $Action -in @('ReconcileHealth', 'PushToWUG', 'DashboardAndPush')
$gcpWUGAction = $Mode -eq 'Provider' -and $Provider -eq 'GCP' -and
    $Action -in @('PushToWUG', 'DashboardAndPush')
$azureWUGAction = $Mode -eq 'Provider' -and $Provider -eq 'Azure' -and
    $Action -in @('PushToWUG', 'DashboardAndPush')
$proxmoxWUGAction = $Mode -eq 'Provider' -and $Provider -eq 'Proxmox' -and $Action -in @('PushToWUG', 'DashboardAndPush')
if ($proxmoxWUGAction -and (@($Target).Count -ne 1 -or $Target[0] -notmatch '^[A-Za-z0-9._-]+$' -or
    -not $ProxmoxPinnedCertificateSha256 -or $AuthMethod -eq 'Password' -or
    @($WUGRestCredentialId).Count -ne 1 -or $WUGRestCredentialId[0] -le 0 -or
    ($UseSystemVault -and -not $SkipVaultPopulate))) {
    throw 'Proxmox provider push requires one explicit target, pinned TLS, token authentication, and one existing WUG REST credential ID. Populate the system vault separately and specify -SkipVaultPopulate.'
}
$taskExecutable = 'powershell.exe'
if ($UsePowerShellCore) {
    if (-not (($Mode -eq 'Provider' -and $Provider -eq 'OCI') -or
        ($Mode -eq 'Runner' -and @($RunnerProviders).Count -eq 1 -and $RunnerProviders[0] -eq 'OCI'))) {
        throw '-UsePowerShellCore currently requires an OCI-only provider or runner task.'
    }
    $coreCommand = Get-Command -Name 'pwsh.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $coreCommand) { throw 'PowerShell 7 (pwsh.exe) is required for -UsePowerShellCore.' }
    $taskExecutable = $coreCommand.Source
    $coreVersion = @(& $taskExecutable -NoProfile -NonInteractive -Command '$PSVersionTable.PSVersion.Major')
    if ($LASTEXITCODE -ne 0 -or $coreVersion.Count -ne 1 -or "$($coreVersion[0])" -notmatch '^\d+$' -or
        [int]$coreVersion[0] -lt 7) {
        throw "PowerShell 7 or newer is required; could not verify '$taskExecutable'."
    }
}
if ($PSBoundParameters.ContainsKey('ApiPort') -and
    ($Mode -ne 'Provider' -or $Provider -notin @('Docker', 'F5', 'Fortinet', 'LoadMaster', 'Nutanix', 'Proxmox', 'Redfish', 'UniFi', 'VMware'))) {
    throw '-ApiPort requires a Provider with an API port.'
}
if ($PSBoundParameters.ContainsKey('ApiPort') -and $PSBoundParameters.ContainsKey('LoadMasterApiPort')) {
    throw 'Specify either -ApiPort or -LoadMasterApiPort, not both.'
}
if ($PSBoundParameters.ContainsKey('AzureSubscriptionFilter') -and
    -not (($Mode -eq 'Provider' -and $Provider -eq 'Azure') -or $Mode -eq 'Runner')) {
    throw '-AzureSubscriptionFilter requires Azure Provider or Runner mode.'
}
if ($PSBoundParameters.ContainsKey('AWSRegion') -and
    -not ($Mode -eq 'Runner' -and $RunnerProviders -contains 'AWS')) {
    throw '-AWSRegion requires AWS to be explicitly selected in Runner mode.'
}
if ($SnmpProfile -and $Mode -eq 'Provider' -and $Provider -notin @('CiscoWLC', 'CUCM', 'NetworkNeighbors')) {
    throw '-SnmpProfile requires a Cisco WLC, CUCM or Network Neighbors provider.'
}
if ($PSBoundParameters.ContainsKey('UniFiMaxDevicesPerSite') -and
    -not (($Mode -eq 'Provider' -and $Provider -eq 'UniFi') -or
        ($Mode -eq 'Runner' -and $RunnerProviders -contains 'UniFi'))) {
    throw '-UniFiMaxDevicesPerSite requires UniFi to be explicitly selected.'
}
$strictProviderPush = $Mode -eq 'Provider' -and $Provider -in @(
    'AWS', 'Azure', 'Bigleaf', 'GCP', 'Linux', 'NetworkNeighbors', 'Nutanix',
    'NvidiaSmi', 'OCI', 'Proxmox', 'Redfish', 'VMware', 'WindowsAttributes', 'WindowsDiskIO'
) -and $Action -in @('PushToWUG', 'DashboardAndPush')
if ($Action -eq 'ReconcileHealth' -or $loadMasterWUGAction) {
    if ($Mode -ne 'Provider' -or $Provider -ne 'LoadMaster' -or $AuthMethod -ne 'Password' -or
        -not $Target -or -not $WUGRestCredentialId -or $Target.Count -ne @($WUGRestCredentialId).Count -or
        ($UseSystemVault -and -not $SkipVaultPopulate)) {
        throw 'LoadMaster WUG operations require Password authentication, explicit targets and one WUG REST credential ID per target. Populate the system vault separately and specify -SkipVaultPopulate.'
    }
    $seenTargets = @{}
    for ($i = 0; $i -lt $Target.Count; $i++) {
        if ($Target[$i] -notmatch '^[A-Za-z0-9._:-]+$' -or $seenTargets.ContainsKey($Target[$i]) -or $WUGRestCredentialId[$i] -le 0) {
            throw 'LoadMaster WUG operations require unique, valid targets and positive WUG REST credential IDs.'
        }
        $seenTargets[$Target[$i]] = $true
    }
    if (($WUGServer -and $WUGServer -notmatch '^[A-Za-z0-9._:-]+$') -or
        ($TaskName -and $TaskName -notmatch '^[A-Za-z0-9._-]+$') -or
        ($OutputPath -and $OutputPath -match '[;''"\r\n]')) {
        throw 'Invalid WUG server, task name, or output path for LoadMaster reconciliation.'
    }
}
elseif ((-not $gcpWUGAction -and -not $azureWUGAction -and -not $proxmoxWUGAction -and $WUGRestCredentialId) -or ($Mode -ne 'Runner' -and $PSBoundParameters.ContainsKey('LoadMasterApiPort'))) {
    throw '-WUGRestCredentialId and -LoadMasterApiPort require a LoadMaster WUG operation.'
}
if ($gcpWUGAction -and (-not $Target -or -not $WUGRestCredentialId -or @($WUGRestCredentialId).Count -ne 1 -or
    $WUGRestCredentialId[0] -le 0 -or ($UseSystemVault -and -not $SkipVaultPopulate))) {
    throw 'GCP provider push requires explicit projects and one existing WUG OAuth2 REST credential ID. Populate the system vault separately and specify -SkipVaultPopulate.'
}
if ($azureWUGAction -and (-not $Target -or @($Target).Count -ne 1 -or
    $Target[0] -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or
    $AzureSubscriptionFilter -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or
    -not $WUGRestCredentialId -or @($WUGRestCredentialId).Count -ne 1 -or $WUGRestCredentialId[0] -le 0 -or
    -not $AzureConfirmSubscriptionVisibility -or ($UseSystemVault -and -not $SkipVaultPopulate))) {
    throw 'Azure provider push requires an explicit tenant and subscription ID, one existing WUG OAuth2 REST credential, and visibility confirmation. Populate the system vault separately and specify -SkipVaultPopulate.'
}
if ($PSBoundParameters.ContainsKey('AzureWUGRestCredentialId') -and
    -not ($Mode -eq 'Runner' -and $PushToWUG -and $RunnerProviders -contains 'Azure')) {
    throw '-AzureWUGRestCredentialId requires an explicit Azure runner push.'
}
if ($ProxmoxWUGRestCredentialId -and -not ($Mode -eq 'Runner' -and $PushToWUG -and $RunnerProviders -contains 'Proxmox')) {
    throw '-ProxmoxWUGRestCredentialId requires an explicit Proxmox runner push.'
}
if ($AzureConfirmSubscriptionVisibility -and -not ($azureWUGAction -or
    ($Mode -eq 'Runner' -and $PushToWUG -and $RunnerProviders -contains 'Azure'))) {
    throw '-AzureConfirmSubscriptionVisibility requires an explicit Azure push.'
}
if ($PSBoundParameters.ContainsKey('GCPWUGRestCredentialId') -and
    -not ($Mode -eq 'Runner' -and $PushToWUG -and $RunnerProviders -contains 'GCP')) {
    throw '-GCPWUGRestCredentialId requires an explicit GCP runner push.'
}
if ($PSBoundParameters.ContainsKey('LoadMasterWUGRestCredentialId') -and
    -not ($Mode -eq 'Runner' -and $PushToWUG -and $RunnerProviders -contains 'LoadMaster')) {
    throw '-LoadMasterWUGRestCredentialId requires an explicit LoadMaster runner push.'
}
foreach ($name in @('F5ApiPort', 'FortinetApiPort', 'NutanixApiPort', 'ProxmoxApiPort', 'RedfishApiPort', 'UniFiApiPort', 'VMwareApiPort')) {
    if ($Mode -ne 'Runner' -and $PSBoundParameters.ContainsKey($name)) {
        throw "-$name requires Runner mode."
    }
    if ($ProxmoxPinnedCertificateSha256 -and
        -not (($Mode -eq 'Provider' -and $Provider -eq 'Proxmox' -and $AuthMethod -ne 'Password') -or
            ($Mode -eq 'Runner' -and $RunnerProviders -contains 'Proxmox'))) {
        throw '-ProxmoxPinnedCertificateSha256 requires Proxmox token discovery.'
    }
}
if ($Mode -eq 'Provider' -and -not $Provider) {
    Write-Error "-Provider is required when Mode is Provider. Valid: $((@($providerScripts.Keys) | Sort-Object) -join ', ')."
    return
}

if ($Mode -eq 'Provider') {
    $scriptPath = $providerScripts[$Provider]
    if (-not (Test-Path $scriptPath)) {
        Write-Error "Provider script not found: $scriptPath"
        return
    }
    if ($Provider -eq 'UniFi' -and $Action -in @('PushToWUG', 'DashboardAndPush') -and -not $AllowApiKeyInMonitorLibrary) {
        Write-Error 'Scheduled UniFi WUG pushes require -AllowApiKeyInMonitorLibrary after reviewing the API-key storage risk.'
        return
    }
}
if (($RequiredVpnTunnels -or $RequiredHaMembers -or $RequiredLicenseStatuses) -and
    -not (($Mode -eq 'Provider' -and $Provider -eq 'Fortinet') -or
        ($Mode -eq 'Runner' -and $RunnerProviders -contains 'Fortinet'))) {
    Write-Error 'Fortinet required-resource options require Fortinet to be explicitly selected.'
    return
}

$configDriftOptions = @{}
foreach ($entry in @(@('ConfigDriftProfile', 'Profile'), @('ConfigDriftCommand', 'Command'), @('ConfigDriftPolicyPack', 'PolicyPack'), @('ConfigDriftStorePath', 'StorePath'))) {
    if ($PSBoundParameters.ContainsKey($entry[0])) { $configDriftOptions[$entry[0]] = @{ Name = $entry[1]; Value = (Get-Variable -Name $entry[0] -ValueOnly) } }
}
if ($ConfigDriftFromWUGGroup -and (($Mode -eq 'Provider' -and $Target) -or
    ($Mode -eq 'Runner' -and $ConfigDriftTarget))) {
    throw 'Select either ConfigDrift targets or -ConfigDriftFromWUGGroup, not both.'
}
if ($PSBoundParameters.ContainsKey('ConfigDriftFromWUGGroup') -and [string]::IsNullOrWhiteSpace($ConfigDriftFromWUGGroup)) {
    throw 'ConfigDrift group name must not be empty.'
}
if ($ConfigDriftUpdateBaseline -and $ConfigDriftApproveBaseline) {
    throw 'Select either ConfigDrift baseline update or approval, not both.'
}
if (($ConfigDriftUpdateBaseline -or $ConfigDriftApproveBaseline) -and $TriggerType -ne 'Once') {
    throw 'ConfigDrift baseline changes require a one-time trigger.'
}
if (($ConfigDriftUpdateBaseline -or $ConfigDriftApproveBaseline) -and $RunNow) {
    throw 'ConfigDrift baseline changes cannot use -RunNow because the registered task would run again. Invoke the runner directly for an immediate change.'
}
if ($configDriftOptions.Count -and -not (($Mode -eq 'Provider' -and $Provider -eq 'ConfigDrift') -or
    ($Mode -eq 'Runner' -and $RunnerProviders -contains 'ConfigDrift'))) {
    throw 'ConfigDrift options require ConfigDrift to be explicitly selected.'
}
if ($ConfigDriftProfile -in @('linux', 'generic') -and -not $ConfigDriftCommand) {
    throw "ConfigDrift profile '$ConfigDriftProfile' requires -ConfigDriftCommand."
}

$certificateOptions = @{}
foreach ($entry in @(@('CertificatesUseWUGDevices', 'UseWUGDevices'), @('CertificatesPorts', 'Ports'),
    @('CertificatesConnectTimeoutMs', 'ConnectTimeoutMs'), @('CertificatesWarningDays', 'WarningDays'),
    @('CertificatesCriticalDays', 'CriticalDays'), @('CertificatesAlertDays', 'AlertDays'))) {
    if ($PSBoundParameters.ContainsKey($entry[0])) {
        $value = Get-Variable -Name $entry[0] -ValueOnly
        if ($entry[0] -eq 'CertificatesUseWUGDevices') { $value = [bool]$value }
        $certificateOptions[$entry[0]] = @{ Name = $entry[1]; Value = $value }
    }
}
if ($certificateOptions.Count -and -not (($Mode -eq 'Provider' -and $Provider -eq 'Certificates') -or
    ($Mode -eq 'Runner' -and $RunnerProviders -contains 'Certificates'))) {
    throw 'Certificate options require Certificates to be explicitly selected.'
}
if ($CertificatesUseWUGDevices -and (($Mode -eq 'Provider' -and $Target) -or
    ($Mode -eq 'Runner' -and $CertificatesTarget))) {
    throw 'Select either explicit certificate targets or -CertificatesUseWUGDevices, not both.'
}
if ($AzureIncludeCostAndQuota -and (($Mode -eq 'Provider' -and $Provider -eq 'Azure' -and $Action -eq 'PushToWUG') -or
    ($Mode -eq 'Runner' -and $PushToWUG -and $SkipDashboard))) {
    throw 'Azure cost reporting requires a dashboard action when pushing to WUG.'
}
if (($PSBoundParameters.ContainsKey('AWSCostReportPath') -or $PSBoundParameters.ContainsKey('AWSUnitPrice')) -and -not $AWSIncludeCostAndQuota) {
    throw 'An AWS cost report path or unit prices requires -AWSIncludeCostAndQuota.'
}
if (($PSBoundParameters.ContainsKey('AzureCostReportPath') -or $PSBoundParameters.ContainsKey('AzureQuotaLocation') -or
    $PSBoundParameters.ContainsKey('AzureUnitPrice')) -and -not $AzureIncludeCostAndQuota) {
    throw 'Azure cost report path, quota locations and unit prices require -AzureIncludeCostAndQuota.'
}
if ($PSBoundParameters.ContainsKey('AWSUnitPrice') -or $PSBoundParameters.ContainsKey('AzureUnitPrice')) {
    . (Join-Path $discoveryDir 'DiscoveryCloudOptions.ps1')
}

$providerTuningOptions = @{}
foreach ($entry in @(@('NetworkNeighborsProtocols', 'Protocols', 'NetworkNeighbors'), @('NetworkNeighborsSnmpPort', 'SnmpPort', 'NetworkNeighbors'),
    @('NetworkNeighborsUseSsh', 'UseSsh', 'NetworkNeighbors'), @('NetworkNeighborsSshCredentialName', 'SshCredentialName', 'NetworkNeighbors'),
    @('RedfishNoDeepWalk', 'NoDeepWalk', 'Redfish'), @('RedfishWalkMaxResources', 'WalkMaxResources', 'Redfish'),
    @('LinuxSshCredentialName', 'SshCredentialName', 'Linux'),
    @('LinuxSshPort', 'SshPort', 'Linux'), @('LinuxTimeoutSeconds', 'TimeoutSeconds', 'Linux'),
    @('LinuxDiskWarnPercent', 'DiskWarnPercent', 'Linux'), @('LinuxDiskFailPercent', 'DiskFailPercent', 'Linux'),
    @('LinuxPatchWarnDays', 'PatchWarnDays', 'Linux'), @('LinuxPatchFailDays', 'PatchFailDays', 'Linux'),
    @('LinuxAllowedPort', 'AllowedPort', 'Linux'),
    @('AWSIncludeCostAndQuota', 'IncludeCostAndQuota', 'AWS'), @('AWSCostReportPath', 'CostReportPath', 'AWS'), @('AWSUnitPrice', 'UnitPrice', 'AWS'),
    @('AzureIncludeCostAndQuota', 'IncludeCostAndQuota', 'Azure'), @('AzureQuotaLocation', 'QuotaLocation', 'Azure'),
    @('AzureCostReportPath', 'CostReportPath', 'Azure'), @('AzureUnitPrice', 'UnitPrice', 'Azure'), @('AzureMetricsTimespan', 'MetricsTimespan', 'Azure'),
    @('AzureMaxPerformanceMonitorsPerDevice', 'MaxPerformanceMonitorsPerDevice', 'Azure'),
    @('ConfigDriftSshCredentialName', 'SshCredentialName', 'ConfigDrift'), @('ConfigDriftSshPort', 'SshPort', 'ConfigDrift'),
    @('ConfigDriftTimeoutSeconds', 'TimeoutSeconds', 'ConfigDrift'), @('ConfigDriftIgnorePattern', 'IgnorePattern', 'ConfigDrift'),
    @('ConfigDriftUseGolden', 'UseGolden', 'ConfigDrift'),
    @('ConfigDriftFromWUGGroup', 'FromWUGGroup', 'ConfigDrift'),
    @('ConfigDriftUpdateBaseline', 'UpdateBaseline', 'ConfigDrift'), @('ConfigDriftApproveBaseline', 'ApproveBaseline', 'ConfigDrift'),
    @('MSClusterCounterClass', 'CounterClass', 'MSCluster'), @('MSClusterMaxPerfMonitorsPerNode', 'MaxPerfMonitorsPerNode', 'MSCluster'),
    @('MSClusterIncludeClusterPerformanceCounters', 'IncludeClusterPerformanceCounters', 'MSCluster'),
    @('MSSQLExcludeDatabase', 'ExcludeDatabase', 'MSSQL'), @('MSSQLExcludeInstance', 'ExcludeInstance', 'MSSQL'),
    @('MSSQLIncludeCounter', 'IncludeCounter', 'MSSQL'), @('MSSQLIncludeInstanceCounter', 'IncludeInstanceCounter', 'MSSQL'),
    @('WindowsAttributesIncludeAttribute', 'IncludeAttribute', 'WindowsAttributes'),
    @('WindowsDiskIODiskType', 'DiskType', 'WindowsDiskIO'), @('WindowsDiskIOIncludeCounter', 'IncludeCounter', 'WindowsDiskIO'),
    @('WindowsDiskIOExcludeInstance', 'ExcludeInstance', 'WindowsDiskIO'))) {
    if ($PSBoundParameters.ContainsKey($entry[0])) {
        if (-not (($Mode -eq 'Provider' -and $Provider -eq $entry[2]) -or
            ($Mode -eq 'Runner' -and $RunnerProviders -contains $entry[2]))) {
            throw "$($entry[0]) requires $($entry[2]) to be explicitly selected."
        }
        $value = Get-Variable -Name $entry[0] -ValueOnly
        if ($entry[1] -eq 'UnitPrice') { $value = ConvertTo-DiscoveryCloudUnitPrice -UnitPrice $value }
        if ($entry[0] -in @('NetworkNeighborsUseSsh', 'RedfishNoDeepWalk', 'AWSIncludeCostAndQuota', 'AzureIncludeCostAndQuota', 'ConfigDriftUseGolden', 'ConfigDriftUpdateBaseline', 'ConfigDriftApproveBaseline', 'MSClusterIncludeClusterPerformanceCounters')) { $value = [bool]$value }
        $providerTuningOptions[$entry[0]] = @{ Name = $entry[1]; Value = $value; Provider = $entry[2] }
    }
}

if (($IncludeProtect -or $UseSeparateProtectKey -or $AllowApiKeyInMonitorLibrary) -and
    -not (($Mode -eq 'Provider' -and $Provider -eq 'UniFi') -or $Mode -eq 'Runner')) {
    Write-Error 'UniFi-specific options require -Mode Provider -Provider UniFi or -Mode Runner.'
    return
}
if ($UseSeparateProtectKey -and -not $IncludeProtect) {
    Write-Error '-UseSeparateProtectKey requires -IncludeProtect.'
    return
}
if ($PushToWUG -and $Mode -ne 'Runner') {
    Write-Error '-PushToWUG is only valid in Runner mode; use -Action for Provider mode.'
    return
}
if ($Mode -eq 'Runner' -and $PushToWUG) {
    if (-not $RunnerProviders -or @($RunnerProviders | Where-Object { $_ -notin @('AWS', 'Azure', 'Bigleaf', 'Certificates', 'CiscoWLC', 'ConfigDrift', 'CUCM', 'Docker', 'F5', 'Fortinet', 'GCP', 'HyperV', 'Linux', 'LoadMaster', 'MSCluster', 'MSSQL', 'NetworkNeighbors', 'NvidiaSmi', 'Nutanix', 'Proxmox', 'Redfish', 'UniFi', 'VMware', 'WindowsAttributes', 'WindowsDiskIO') }).Count) {
        Write-Error 'Runner WUG push requires explicitly selecting only AWS, Azure, Bigleaf, Certificates, CiscoWLC, ConfigDrift, CUCM, Docker, F5, Fortinet, GCP, HyperV, Linux, LoadMaster, MSCluster, MSSQL, NetworkNeighbors, NvidiaSmi, Nutanix, Proxmox, Redfish, UniFi, VMware, WindowsAttributes and/or WindowsDiskIO.'
        return
    }
    if ($RunnerProviders -contains 'Proxmox' -and ($ProxmoxTarget -notmatch '^[A-Za-z0-9._-]+$' -or
        -not $ProxmoxPinnedCertificateSha256 -or -not $ProxmoxWUGRestCredentialId -or ($UseSystemVault -and -not $SkipVaultPopulate))) {
        throw 'Proxmox runner push requires one explicit target, pinned TLS, and an existing WUG REST credential ID. Populate the system vault separately and specify -SkipVaultPopulate.'
    }
    if ($RunnerProviders -contains 'LoadMaster' -and ($LoadMasterAuthMethod -ne 'Password' -or
        -not $LoadMasterTarget -or @($LoadMasterTarget).Count -ne 1 -or $LoadMasterTarget[0] -notmatch '^[A-Za-z0-9._:-]+$' -or -not $LoadMasterWUGRestCredentialId -or
        ($UseSystemVault -and -not $SkipVaultPopulate))) {
        throw 'LoadMaster runner push requires a valid target, Password authentication, and an explicit WUG REST credential ID. Populate the system vault separately and specify -SkipVaultPopulate.'
    }
    if ($RunnerProviders -contains 'GCP' -and (-not $GCPTarget -or -not $GCPWUGRestCredentialId -or
        ($UseSystemVault -and -not $SkipVaultPopulate))) {
        throw 'GCP runner push requires explicit projects and an existing WUG OAuth2 REST credential ID. Populate the system vault separately and specify -SkipVaultPopulate.'
    }
    if ($RunnerProviders -contains 'Azure' -and (
        $AzureTarget -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or
        $AzureSubscriptionFilter -notmatch '^[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$' -or
        $AzureWUGRestCredentialId -le 0 -or -not $AzureConfirmSubscriptionVisibility -or
        ($UseSystemVault -and -not $SkipVaultPopulate))) {
        throw 'Azure runner push requires an explicit tenant and subscription ID, an existing WUG OAuth2 REST credential, and visibility confirmation. Populate the system vault separately and specify -SkipVaultPopulate.'
    }
    if ($RunnerProviders -contains 'UniFi' -and -not $AllowApiKeyInMonitorLibrary) {
        Write-Error 'Scheduled UniFi WUG pushes require -AllowApiKeyInMonitorLibrary after reviewing the API-key storage risk.'
        return
    }
}

if ($Mode -eq 'Runner' -and -not (Test-Path $runnerScript)) {
    Write-Error "Runner script not found: $runnerScript"
    return
}
# endregion

# ============================================================================
# region  Build PowerShell Arguments
# ============================================================================
if ($Mode -eq 'Provider') {
    $scriptPath = $providerScripts[$Provider]

    # --- Resolve output path (must be known before building args) ---
    if (-not $OutputPath) {
        if ($UseSystemVault) {
            # SYSTEM cannot access %LOCALAPPDATA% — use ProgramData instead
            $OutputPath = Join-Path $env:ProgramData 'WhatsUpGoldPS\Output'
        }
        else {
            $OutputPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output'
        }
    }
    if (-not (Test-Path $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
        Set-RestrictedDirectoryAcl -Path $OutputPath
    }
    $logDir = Join-Path $OutputPath 'logs'
    if (-not (Test-Path $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        Set-RestrictedDirectoryAcl -Path $logDir
    }

    # Build script-level arguments (no powershell.exe flags)
    # The script path is kept separate to avoid double-quote issues in -Command
    $scriptArgs = ''

    if ($Target) {
        $targetStr = ($Target | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ','
        $scriptArgs += " -Target $targetStr"
    }
    if ($Action) {
        $scriptArgs += " -Action $Action"
    }
    if ($loadMasterWUGAction -or $gcpWUGAction -or $azureWUGAction -or $proxmoxWUGAction) {
        $scriptArgs += " -WUGRestCredentialId $($WUGRestCredentialId -join ',')"
    }
    if ($azureWUGAction) { $scriptArgs += ' -ConfirmSubscriptionVisibility' }
    if ($PSBoundParameters.ContainsKey('ApiPort')) { $scriptArgs += " -ApiPort $ApiPort" }
    elseif ($loadMasterWUGAction) { $scriptArgs += " -ApiPort $LoadMasterApiPort" }
    if ($Provider -eq 'Proxmox' -and $ProxmoxPinnedCertificateSha256) {
        $scriptArgs += " -PinnedCertificateSha256 '$ProxmoxPinnedCertificateSha256'"
    }
    if ($Provider -eq 'Azure' -and $AzureSubscriptionFilter) {
        $scriptArgs += " -SubscriptionFilter '$($AzureSubscriptionFilter.Replace("'", "''"))'"
    }
    if ($Provider -eq 'OCI' -and $OCIRegion) {
        $scriptArgs += " -Region '$($OCIRegion.Replace("'", "''"))'"
    }
    if ($Provider -eq 'UniFi' -and $PSBoundParameters.ContainsKey('UniFiMaxDevicesPerSite')) {
        $scriptArgs += " -MaxDevicesPerSite $UniFiMaxDevicesPerSite"
    }
    if ($strictProviderPush) {
        $scriptArgs += ' -RequireCompletePush'
    }
    if ($WUGServer) {
        $scriptArgs += " -WUGServer '$($WUGServer.Replace("'", "''"))'"
    }
    if ($OutputPath) {
        $scriptArgs += " -OutputPath '$($OutputPath.Replace("'", "''"))'"
    }
    if ($AuthMethod) {
        if ($Provider -in @('CUCM', 'CiscoWLC', 'NetworkNeighbors')) {
            # SNMP providers use -SnmpVersion instead of -AuthMethod
            $snmpVer = switch ($AuthMethod) { 'SnmpV1' { 1 } 'SnmpV2' { 2 } 'SnmpV3' { 3 } default { throw 'Invalid SNMP authentication method.' } }
            $scriptArgs += " -SnmpVersion $snmpVer"
        }
        else {
            $scriptArgs += " -AuthMethod $AuthMethod"
        }
    }
    if ($SnmpProfile) { $scriptArgs += " -SnmpProfile '$SnmpProfile'" }
    if ($IncludeProtect) { $scriptArgs += ' -IncludeProtect' }
    if ($UseSeparateProtectKey) { $scriptArgs += ' -UseSeparateProtectKey' }
    if ($AllowApiKeyInMonitorLibrary) { $scriptArgs += ' -AllowApiKeyInMonitorLibrary' }
    foreach ($name in @('RequiredVpnTunnels', 'RequiredHaMembers', 'RequiredLicenseStatuses')) {
        $values = Get-Variable -Name $name -ValueOnly
        if ($values) { $scriptArgs += " -$name $(($values | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ',')" }
    }
    if ($Provider -eq 'ConfigDrift') {
        foreach ($option in $configDriftOptions.Values) {
            $quoted = @($option.Value | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ','
            $scriptArgs += " -$($option.Name) $quoted"
        }
    }
    foreach ($option in $certificateOptions.Values) {
        if ($option.Name -eq 'UseWUGDevices') {
            if ($option.Value) { $scriptArgs += ' -UseWUGDevices' }
        }
        else { $scriptArgs += " -$($option.Name) $($option.Value -join ',')" }
    }
    foreach ($option in $providerTuningOptions.Values) {
        if ($option.Name -in @('UseSsh', 'NoDeepWalk', 'IncludeCostAndQuota', 'UseGolden', 'UpdateBaseline', 'ApproveBaseline', 'IncludeClusterPerformanceCounters')) {
            if ($option.Value) { $scriptArgs += " -$($option.Name)" }
        }
        elseif ($option.Name -eq 'UnitPrice') {
            $pairs = @($option.Value.GetEnumerator() | ForEach-Object { "'$($_.Key)'=" + $_.Value.ToString('R', [Globalization.CultureInfo]::InvariantCulture) })
            $scriptArgs += " -UnitPrice @{$($pairs -join ';')}"
        }
        else {
            $quoted = @($option.Value | ForEach-Object { "'" + ([string]$_).Replace("'", "''") + "'" }) -join ','
            $scriptArgs += " -$($option.Name) $quoted"
        }
    }
    $scriptArgs += ' -NonInteractive'
    # Legacy $psArgs kept for display purposes
    $psArgs = "-NoProfile -NonInteractive -ExecutionPolicy $ExecutionPolicy -File `"$scriptPath`"$scriptArgs"

    if (-not $TaskName) {
        $TaskName = "DiscoverySync-$Provider"
    }

    # ---- UseSystemVault: set LocalMachine vault scope and optionally populate ----
    if ($UseSystemVault) {
        Write-Host ''
        Write-Host '  =================================================================' -ForegroundColor DarkCyan
        Write-Host '   System Vault Setup (-UseSystemVault)' -ForegroundColor Cyan
        Write-Host '  =================================================================' -ForegroundColor DarkCyan
        Write-Host '  Task will run as SYSTEM using the LocalMachine DPAPI vault.' -ForegroundColor Yellow
        Write-Host "  Vault path: $(Join-Path $env:ProgramData 'WhatsUpGoldPS\Vault')" -ForegroundColor DarkGray
        Write-Host ''

        if ($SkipVaultPopulate) {
            Write-Host '  -SkipVaultPopulate: assuming vault is already populated.' -ForegroundColor DarkGray
            Write-Host '  Run Initialize-WUGDiscoveryVault.ps1 first if credentials are missing.' -ForegroundColor DarkGray
        }
        else {
            Write-Host '  Loading DiscoveryHelpers and switching to LocalMachine scope...' -ForegroundColor DarkGray
            $previousPopulateScope = $env:WUG_VAULT_SCOPE
            . (Join-Path $discoveryDir 'DiscoveryHelpers.ps1')
            Set-DiscoveryVaultScope -Scope LocalMachine

            Write-Host ''
            Write-Host "  Running $Provider setup interactively to collect and store credentials..." -ForegroundColor Cyan
            Write-Host '  Answer the prompts -- credentials go into the LocalMachine vault.' -ForegroundColor Yellow
            Write-Host ''

            $vaultArgs = @{ Action = 'None' }
            if ($Target)     { $vaultArgs['Target']     = $Target }
            if ($PSBoundParameters.ContainsKey('ApiPort')) { $vaultArgs['ApiPort'] = $ApiPort }
            if ($Provider -eq 'Azure' -and $AzureSubscriptionFilter) { $vaultArgs['SubscriptionFilter'] = $AzureSubscriptionFilter }
            if ($WUGServer)  { $vaultArgs['WUGServer']  = $WUGServer }
            if ($IncludeProtect) { $vaultArgs['IncludeProtect'] = $true }
            if ($UseSeparateProtectKey) { $vaultArgs['UseSeparateProtectKey'] = $true }
            if ($Provider -eq 'ConfigDrift') {
                foreach ($option in $configDriftOptions.Values) { $vaultArgs[$option.Name] = $option.Value }
            }
            foreach ($option in $providerTuningOptions.Values) {
                if ($option.Provider -eq $Provider -and $option.Name -in @('UseSsh', 'SshCredentialName')) {
                    $vaultArgs[$option.Name] = $option.Value
                }
            }
            if ($AuthMethod) {
                if ($Provider -in @('CUCM', 'CiscoWLC', 'NetworkNeighbors')) {
                    $snmpVer = switch ($AuthMethod) { 'SnmpV1' { 1 } 'SnmpV2' { 2 } 'SnmpV3' { 3 } default { throw 'Invalid SNMP authentication method.' } }
                    $vaultArgs['SnmpVersion'] = $snmpVer
                }
                else {
                    $vaultArgs['AuthMethod'] = $AuthMethod
                }
            }
            if ($SnmpProfile) { $vaultArgs['SnmpProfile'] = $SnmpProfile }
            if ($Provider -in @('CUCM', 'CiscoWLC', 'NetworkNeighbors')) {
                $vaultArgs['CollectCredentialsOnly'] = $true
                if ($Provider -eq 'CiscoWLC') { $vaultArgs['Community'] = '' }
            }
            try { & $providerScripts[$Provider] @vaultArgs }
            finally { $env:WUG_VAULT_SCOPE = $previousPopulateScope }

            Write-Host ''
            Write-Host '  Vault populated. Registering task as SYSTEM...' -ForegroundColor Green
            Write-Host ''
        }
    }
}
elseif ($Mode -eq 'Runner') {
    # --- Resolve output path ---
    if (-not $OutputPath) {
        $OutputPath = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output'
    }
    if (-not (Test-Path $OutputPath)) {
        New-Item -ItemType Directory -Path $OutputPath -Force | Out-Null
        Set-RestrictedDirectoryAcl -Path $OutputPath
    }
    $logDir = Join-Path $OutputPath 'logs'
    if (-not (Test-Path $logDir)) {
        New-Item -ItemType Directory -Path $logDir -Force | Out-Null
        Set-RestrictedDirectoryAcl -Path $logDir
    }

    # Build script-level arguments (no powershell.exe flags)
    $scriptPath = $runnerScript
    $scriptArgs = ' -NonInteractive'

    if ($RunnerProviders) {
        foreach ($rp in $RunnerProviders) {
            $scriptArgs += " -Run$rp 1"
        }
    }
    foreach ($name in @('AWSRegion', 'AzureTarget', 'AzureSubscriptionFilter', 'CertificatesTarget', 'CiscoWLCTarget', 'ConfigDriftTarget', 'CUCMTarget', 'DockerTarget', 'F5Target', 'FortinetTarget', 'GCPTarget', 'HyperVTarget', 'LoadMasterTarget', 'NutanixTarget', 'OCITarget', 'OCIRegion', 'ProxmoxTarget', 'VMwareTarget', 'WindowsAttributesTarget', 'WindowsDiskIOTarget', 'LinuxTarget', 'MSClusterTarget', 'MSSQLTarget', 'NetworkNeighborsTarget', 'NvidiaSmiTarget', 'RedfishTarget', 'UniFiTarget', 'RequiredVpnTunnels', 'RequiredHaMembers', 'RequiredLicenseStatuses')) {
        $targets = Get-Variable -Name $name -ValueOnly
        if ($targets) {
            $targetStr = ($targets | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ','
            $scriptArgs += " -$name $targetStr"
        }
    }
    foreach ($name in $configDriftOptions.Keys) {
        $quoted = @($configDriftOptions[$name].Value | ForEach-Object { "'" + $_.Replace("'", "''") + "'" }) -join ','
        $scriptArgs += " -$name $quoted"
    }
    foreach ($name in $certificateOptions.Keys) {
        $option = $certificateOptions[$name]
        if ($name -eq 'CertificatesUseWUGDevices') {
            if ($option.Value) { $scriptArgs += " -$name" }
        }
        else { $scriptArgs += " -$name $($option.Value -join ',')" }
    }
    foreach ($name in $providerTuningOptions.Keys) {
        $option = $providerTuningOptions[$name]
        if ($option.Name -in @('UseSsh', 'NoDeepWalk', 'IncludeCostAndQuota', 'UseGolden', 'UpdateBaseline', 'ApproveBaseline', 'IncludeClusterPerformanceCounters')) {
            if ($option.Value) { $scriptArgs += " -$name" }
        }
        elseif ($option.Name -eq 'UnitPrice') {
            $pairs = @($option.Value.GetEnumerator() | ForEach-Object { "'$($_.Key)'=" + $_.Value.ToString('R', [Globalization.CultureInfo]::InvariantCulture) })
            $scriptArgs += " -$name @{$($pairs -join ';')}"
        }
        else {
            $quoted = @($option.Value | ForEach-Object { "'" + ([string]$_).Replace("'", "''") + "'" }) -join ','
            $scriptArgs += " -$name $quoted"
        }
    }
    if ($PSBoundParameters.ContainsKey('DockerApiPort')) { $scriptArgs += " -DockerApiPort $DockerApiPort" }
    if ($ProxmoxPinnedCertificateSha256) { $scriptArgs += " -ProxmoxPinnedCertificateSha256 '$ProxmoxPinnedCertificateSha256'" }
    if ($ProxmoxWUGRestCredentialId) { $scriptArgs += " -ProxmoxWUGRestCredentialId $ProxmoxWUGRestCredentialId" }
    foreach ($name in @('F5ApiPort', 'FortinetApiPort', 'LoadMasterApiPort', 'NutanixApiPort', 'ProxmoxApiPort', 'RedfishApiPort', 'UniFiApiPort', 'VMwareApiPort')) {
        if ($PSBoundParameters.ContainsKey($name)) { $scriptArgs += " -$name $(Get-Variable -Name $name -ValueOnly)" }
    }
    if ($PSBoundParameters.ContainsKey('UniFiMaxDevicesPerSite')) { $scriptArgs += " -UniFiMaxDevicesPerSite $UniFiMaxDevicesPerSite" }
    if ($LoadMasterAuthMethod) { $scriptArgs += " -LoadMasterAuthMethod $LoadMasterAuthMethod" }
    if ($LoadMasterWUGRestCredentialId) { $scriptArgs += " -LoadMasterWUGRestCredentialId $LoadMasterWUGRestCredentialId" }
    if ($GCPWUGRestCredentialId) { $scriptArgs += " -GCPWUGRestCredentialId $GCPWUGRestCredentialId" }
    if ($AzureWUGRestCredentialId) { $scriptArgs += " -AzureWUGRestCredentialId $AzureWUGRestCredentialId" }
    if ($Mode -eq 'Runner' -and $AzureConfirmSubscriptionVisibility) { $scriptArgs += ' -AzureConfirmSubscriptionVisibility' }
    if ($SnmpProfile) { $scriptArgs += " -SnmpProfile '$SnmpProfile'" }
    if ($IncludeProtect) { $scriptArgs += ' -IncludeProtect' }
    if ($UseSeparateProtectKey) { $scriptArgs += ' -UseSeparateProtectKey' }
    if ($PushToWUG) { $scriptArgs += ' -PushToWUG' }
    if ($PushToWUG -and $AllowApiKeyInMonitorLibrary) { $scriptArgs += ' -AllowApiKeyInMonitorLibrary' }
    if (($PushToWUG -or $ConfigDriftFromWUGGroup) -and $WUGServer) { $scriptArgs += " -WUGServer '$($WUGServer.Replace("'", "''"))'" }

    if ($OutputPath) {
        $scriptArgs += " -OutputPath '$($OutputPath.Replace("'", "''"))'"
    }
    # Legacy $psArgs kept for display purposes
    $psArgs = "-NoProfile -NonInteractive -ExecutionPolicy $ExecutionPolicy -File `"$runnerScript`"$scriptArgs"

    if (-not $TaskName) {
        if ($RunnerProviders) {
            $TaskName = "DiscoveryRunner-$($RunnerProviders -join '-')"
        }
        else {
            $TaskName = 'DiscoveryRunner-All'
        }
    }
}
# endregion

# ============================================================================
# region  Build Trigger
# ============================================================================
$timeParts = $TimeOfDay -split ':'
$startTime = (Get-Date -Hour ([int]$timeParts[0]) -Minute ([int]$timeParts[1]) -Second 0)

switch ($TriggerType) {
    'Daily' {
        $trigger = New-ScheduledTaskTrigger -Daily -At $startTime
    }
    'Hourly' {
        # Daily trigger with repetition interval
        $trigger = New-ScheduledTaskTrigger -Once -At $startTime `
            -RepetitionInterval (New-TimeSpan -Minutes $RepeatIntervalMinutes) `
            -RepetitionDuration (New-TimeSpan -Days 365)
    }
    'AtStartup' {
        $trigger = New-ScheduledTaskTrigger -AtStartup
    }
    'Once' {
        if ($startTime -le (Get-Date)) { $startTime = $startTime.AddDays(1) }
        $trigger = New-ScheduledTaskTrigger -Once -At $startTime
    }
}
# endregion

# ============================================================================
# region  Build Task Action + Settings
# ============================================================================
# Validate the script exists before encoding -- catches wrong path early.
if (-not (Test-Path -LiteralPath $scriptPath)) {
    Write-Error "Script not found at: $scriptPath -- task NOT registered."
    return
}

# Build the full command as a proper multi-line script, then encode as Base64
# for -EncodedCommand. This avoids ALL quoting issues with Task Scheduler.
#
# Wrapper design goals:
#   1. Always produce a log -- even if the main script crashes immediately.
#   2. Recreate the log directory if deleted since registration.
#   3. Log startup context (user, machine, PID, datetime, script+args) BEFORE
#      calling the script so there is always evidence the task actually fired.
#   4. Fall back to plain Out-File if Start-Transcript itself fails.
#   5. Report the script exit code explicitly at the bottom of every log.
$escapedLogDir = $logDir.Replace("'", "''")
$escapedTaskName = $TaskName.Replace("'", "''")
$escapedScriptPath = $scriptPath.Replace("'", "''")
$fullCommand = @"
`$ErrorActionPreference = 'Continue'
`$logDir  = '$escapedLogDir'
`$logBase = '${escapedTaskName}_'

if (-not (Test-Path `$logDir)) {
    try { New-Item -ItemType Directory -Path `$logDir -Force | Out-Null } catch {}
}
`$logFile = Join-Path `$logDir (`$logBase + (Get-Date -Format 'yyyyMMdd_HHmmss') + '-' + [guid]::NewGuid().ToString('N') + '.log')

`$transcriptStarted = `$false
try {
    Start-Transcript -Path `$logFile -Force | Out-Null
    `$transcriptStarted = `$true
} catch {
    try {
        `$msg = "[`$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')] Start-Transcript FAILED: `$_``n" +
                "User=`$env:USERDOMAIN\`$env:USERNAME  Machine=`$env:COMPUTERNAME  PID=`$PID"
        `$msg | Out-File -FilePath `$logFile -Encoding UTF8 -Force
    } catch {}
}

`$env:WUG_VAULT_SCOPE = '$(if ($UseSystemVault) { 'LocalMachine' } else { 'CurrentUser' })'
Write-Host ''
Write-Host '=== Discovery Scheduled Task ==='
Write-Host 'Task     : ${escapedTaskName}'
Write-Host 'Script   : $escapedScriptPath'
Write-Host 'Args     : configured for the selected discovery task'
Write-Host "Vault    : $(if ($UseSystemVault) { 'LocalMachine (SYSTEM-accessible)' } else { 'CurrentUser' })"
Write-Host "DateTime : `$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
Write-Host "User     : `$env:USERDOMAIN\`$env:USERNAME"
Write-Host "Machine  : `$env:COMPUTERNAME"
Write-Host "PID      : `$PID"
Write-Host "WorkDir  : `$(Get-Location)"
Write-Host ''

`$exitCode = 0
try {
    `$script:discoveryTaskErrorCount = 0
    `$global:LASTEXITCODE = 0
    & '$escapedScriptPath'$scriptArgs 2>&1 | ForEach-Object {
        if (`$_ -is [System.Management.Automation.ErrorRecord]) {
            `$script:discoveryTaskErrorCount++
            Write-Error -ErrorRecord `$_ -ErrorAction Continue
        } else { `$_ }
    }
    if (`$LASTEXITCODE) { `$exitCode = `$LASTEXITCODE }
    if (`$script:discoveryTaskErrorCount -gt 0 -and `$exitCode -eq 0) { `$exitCode = 1 }
} catch {
    Write-Host "FATAL: `$_"
    Write-Host `$_.ScriptStackTrace
    `$exitCode = 1
}

Write-Host ''
Write-Host "Exit code : `$exitCode"
Write-Host "Completed : `$(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"

if (`$transcriptStarted) { try { Stop-Transcript } catch {} }
exit `$exitCode
"@

if ($UseEncodedCommand) {
    # Legacy: use -EncodedCommand (may be blocked by EDR products).
    $encodedBytes = [System.Text.Encoding]::Unicode.GetBytes($fullCommand)
    $encodedCommand = [Convert]::ToBase64String($encodedBytes)
    $wrapperArgs = "-NoProfile -NonInteractive -ExecutionPolicy $ExecutionPolicy -EncodedCommand $encodedCommand"
}
else {
    # Default: use the signed Invoke-DiscoveryTask.ps1 wrapper with -File.
    # Works with -ExecutionPolicy RemoteSigned because the wrapper is
    # Authenticode-signed as part of the module distribution.
    $taskRunner = Join-Path $discoveryDir 'Invoke-DiscoveryTask.ps1'
    if (-not (Test-Path -LiteralPath $taskRunner)) {
        Write-Warning "Invoke-DiscoveryTask.ps1 not found at: $taskRunner -- falling back to -EncodedCommand."
        $encodedBytes = [System.Text.Encoding]::Unicode.GetBytes($fullCommand)
        $encodedCommand = [Convert]::ToBase64String($encodedBytes)
        $wrapperArgs = "-NoProfile -NonInteractive -ExecutionPolicy $ExecutionPolicy -EncodedCommand $encodedCommand"
    }
    else {
        # Build the ScriptArgs string for the task runner (key=value;key=value)
        # Built directly from typed parameters to avoid quoting/parsing issues.
        $runnerParts = [System.Collections.Generic.List[string]]::new()
        if ($Mode -eq 'Provider' -and $Target) {
            if (@($Target | Where-Object { $_ -match '[,;]' }).Count) {
                $encodedValue = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject @($Target) -Compress)))
                $runnerParts.Add("Target:json64=$encodedValue")
            }
            else { $runnerParts.Add("Target=$($Target -join ',')") }
        }
        if ($Mode -eq 'Provider' -and $Action) { $runnerParts.Add("Action=$Action") }
        if ($loadMasterWUGAction -or $gcpWUGAction -or $azureWUGAction -or $proxmoxWUGAction) {
            $runnerParts.Add("WUGRestCredentialId=$($WUGRestCredentialId -join ',')")
        }
        if ($azureWUGAction) { $runnerParts.Add('ConfirmSubscriptionVisibility=true') }
        if ($Mode -eq 'Provider' -and $PSBoundParameters.ContainsKey('ApiPort')) { $runnerParts.Add("ApiPort=$ApiPort") }
        elseif ($loadMasterWUGAction) { $runnerParts.Add("ApiPort=$LoadMasterApiPort") }
        if ($Mode -eq 'Provider' -and $Provider -eq 'Proxmox' -and $ProxmoxPinnedCertificateSha256) {
            $runnerParts.Add("PinnedCertificateSha256=$ProxmoxPinnedCertificateSha256")
        }
        if ($Mode -eq 'Provider' -and $Provider -eq 'Azure' -and $AzureSubscriptionFilter) {
            $json = ConvertTo-Json -InputObject $AzureSubscriptionFilter -Compress
            $encodedValue = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
            $runnerParts.Add("SubscriptionFilter:json64=$encodedValue")
        }
        if ($Mode -eq 'Provider' -and $Provider -eq 'OCI' -and $OCIRegion) {
            $json = ConvertTo-Json -InputObject $OCIRegion -Compress
            $encodedValue = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
            $runnerParts.Add("Region:json64=$encodedValue")
        }
        if ($PSBoundParameters.ContainsKey('UniFiMaxDevicesPerSite')) {
            $limitName = if ($Mode -eq 'Provider') { 'MaxDevicesPerSite' } else { 'UniFiMaxDevicesPerSite' }
            $runnerParts.Add("$limitName=$UniFiMaxDevicesPerSite")
        }
        if ($strictProviderPush) {
            $runnerParts.Add('RequireCompletePush=true')
        }
        if ($OutputPath) {
            $encodedValue = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $OutputPath -Compress)))
            $runnerParts.Add("OutputPath:json64=$encodedValue")
        }
        if (($Mode -eq 'Provider' -or ($Mode -eq 'Runner' -and ($PushToWUG -or $ConfigDriftFromWUGGroup))) -and $WUGServer) {
            if ($WUGServer -match '[,;]') {
                $encodedValue = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $WUGServer -Compress)))
                $runnerParts.Add("WUGServer:json64=$encodedValue")
            }
            else { $runnerParts.Add("WUGServer=$WUGServer") }
        }
        if ($Mode -eq 'Provider' -and $AuthMethod) {
            if ($Provider -in @('CUCM', 'CiscoWLC', 'NetworkNeighbors')) {
                $snmpVer = switch ($AuthMethod) { 'SnmpV1' { 1 } 'SnmpV2' { 2 } 'SnmpV3' { 3 } default { throw 'Invalid SNMP authentication method.' } }
                $runnerParts.Add("SnmpVersion=$snmpVer")
            }
            else {
                $runnerParts.Add("AuthMethod=$AuthMethod")
            }
        }
        if ($SnmpProfile) { $runnerParts.Add("SnmpProfile=$SnmpProfile") }
        if ($IncludeProtect) { $runnerParts.Add('IncludeProtect=true') }
        if ($UseSeparateProtectKey) { $runnerParts.Add('UseSeparateProtectKey=true') }
        if ($Mode -eq 'Provider' -and $Provider -eq 'Fortinet') {
            foreach ($name in @('RequiredVpnTunnels', 'RequiredHaMembers', 'RequiredLicenseStatuses')) {
                $values = Get-Variable -Name $name -ValueOnly
                if ($values) { $runnerParts.Add("$name=$($values -join ',')") }
            }
        }
        if ($AllowApiKeyInMonitorLibrary -and ($Mode -eq 'Provider' -or $PushToWUG)) { $runnerParts.Add('AllowApiKeyInMonitorLibrary=true') }
        if ($Mode -eq 'Runner' -and $PushToWUG) { $runnerParts.Add('PushToWUG=true') }
        if ($Mode -eq 'Runner' -and $RunnerProviders) {
            foreach ($rp in $RunnerProviders) { $runnerParts.Add("Run$rp=true") }
        }
        if ($Mode -eq 'Runner') {
            foreach ($name in @('AWSRegion', 'AzureTarget', 'AzureSubscriptionFilter', 'CertificatesTarget', 'CiscoWLCTarget', 'ConfigDriftTarget', 'CUCMTarget', 'DockerTarget', 'F5Target', 'FortinetTarget', 'GCPTarget', 'HyperVTarget', 'LoadMasterTarget', 'NutanixTarget', 'OCITarget', 'OCIRegion', 'ProxmoxTarget', 'VMwareTarget', 'WindowsAttributesTarget', 'WindowsDiskIOTarget', 'LinuxTarget', 'MSClusterTarget', 'MSSQLTarget', 'NetworkNeighborsTarget', 'NvidiaSmiTarget', 'RedfishTarget', 'UniFiTarget', 'RequiredVpnTunnels', 'RequiredHaMembers', 'RequiredLicenseStatuses')) {
                $targets = Get-Variable -Name $name -ValueOnly
                if ($targets) {
                    if (@($targets | Where-Object { $_ -match '[,;]' }).Count) {
                        $encodedValue = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $targets -Compress)))
                        $runnerParts.Add("${name}:json64=$encodedValue")
                    }
                    else { $runnerParts.Add("$name=$($targets -join ',')") }
                }
            }
            if ($PSBoundParameters.ContainsKey('DockerApiPort')) { $runnerParts.Add("DockerApiPort=$DockerApiPort") }
            if ($ProxmoxPinnedCertificateSha256) { $runnerParts.Add("ProxmoxPinnedCertificateSha256=$ProxmoxPinnedCertificateSha256") }
            if ($ProxmoxWUGRestCredentialId) { $runnerParts.Add("ProxmoxWUGRestCredentialId=$ProxmoxWUGRestCredentialId") }
            foreach ($name in @('F5ApiPort', 'FortinetApiPort', 'LoadMasterApiPort', 'NutanixApiPort', 'ProxmoxApiPort', 'RedfishApiPort', 'UniFiApiPort', 'VMwareApiPort')) {
                if ($PSBoundParameters.ContainsKey($name)) { $runnerParts.Add("$name=$(Get-Variable -Name $name -ValueOnly)") }
            }
            if ($LoadMasterAuthMethod) { $runnerParts.Add("LoadMasterAuthMethod=$LoadMasterAuthMethod") }
            if ($LoadMasterWUGRestCredentialId) { $runnerParts.Add("LoadMasterWUGRestCredentialId=$LoadMasterWUGRestCredentialId") }
            if ($GCPWUGRestCredentialId) { $runnerParts.Add("GCPWUGRestCredentialId=$GCPWUGRestCredentialId") }
            if ($AzureWUGRestCredentialId) { $runnerParts.Add("AzureWUGRestCredentialId=$AzureWUGRestCredentialId") }
            if ($AzureConfirmSubscriptionVisibility) { $runnerParts.Add('AzureConfirmSubscriptionVisibility=true') }
        }
        foreach ($name in $configDriftOptions.Keys) {
            $option = $configDriftOptions[$name]
            $parameterName = if ($Mode -eq 'Provider') { $option.Name } else { $name }
            $value = if ($name -in @('ConfigDriftCommand', 'ConfigDriftPolicyPack')) { ,@($option.Value) } else { $option.Value }
            $json = ConvertTo-Json -InputObject $value -Compress -Depth 3
            $encodedValue = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
            $runnerParts.Add("${parameterName}:json64=$encodedValue")
        }
        foreach ($name in $certificateOptions.Keys) {
            $option = $certificateOptions[$name]
            $parameterName = if ($Mode -eq 'Provider') { $option.Name } else { $name }
            $value = if ($name -eq 'CertificatesPorts') { ,@($option.Value) } else { $option.Value }
            $json = ConvertTo-Json -InputObject $value -Compress -Depth 3
            $encodedValue = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
            $runnerParts.Add("${parameterName}:json64=$encodedValue")
        }
        foreach ($name in $providerTuningOptions.Keys) {
            $option = $providerTuningOptions[$name]
            $parameterName = if ($Mode -eq 'Provider') { $option.Name } else { $name }
            $value = if ($name -in @('NetworkNeighborsProtocols', 'LinuxAllowedPort', 'AzureQuotaLocation', 'ConfigDriftIgnorePattern',
                'MSClusterCounterClass', 'MSSQLExcludeDatabase', 'MSSQLExcludeInstance', 'MSSQLIncludeCounter',
                'MSSQLIncludeInstanceCounter', 'WindowsAttributesIncludeAttribute', 'WindowsDiskIOIncludeCounter', 'WindowsDiskIOExcludeInstance')) { ,@($option.Value) } else { $option.Value }
            $json = ConvertTo-Json -InputObject $value -Compress -Depth 3
            $encodedValue = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
            $runnerParts.Add("${parameterName}:json64=$encodedValue")
        }
        $runnerParts.Add("NonInteractive=true")
        $runnerScriptArgs = $runnerParts -join ';'

        $vaultArg = if ($UseSystemVault) { ' -VaultScope LocalMachine' } else { ' -VaultScope CurrentUser' }
        $wrapperArgs = "-NoProfile -NonInteractive -ExecutionPolicy $ExecutionPolicy -File `"$taskRunner`" -Script `"$scriptPath`" -ScriptArgs `"$runnerScriptArgs`" -LogDir `"$logDir`" -TaskName `"$TaskName`"$vaultArg"
    }
}

$taskAction = New-ScheduledTaskAction `
    -Execute $taskExecutable `
    -Argument $wrapperArgs `
    -WorkingDirectory $discoveryDir

# Determine task principal (who the task runs as).
# SYSTEM only when -UseSystemVault is explicitly requested (requires admin + LocalMachine vault).
# Otherwise run as current user with S4U (or Interactive fallback).
$currentUser = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name

if ($UseSystemVault) {
    # SYSTEM runs whether logged in or not, uses LocalMachine DPAPI vault
    $principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Limited
    $runAsLabel = 'SYSTEM (runs whether logged in or not)'
}
else {
    # Run as current user — uses their CurrentUser DPAPI vault.
    # Try S4U first (runs whether logged in or not, no password needed).
    # Falls back to Interactive if S4U is rejected (e.g., Microsoft accounts).
    $principal = $null
    try {
        $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType S4U -RunLevel Limited
    }
    catch {
        $principal = $null
    }
    if (-not $principal) {
        $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
        $runAsLabel = "$currentUser (runs only when logged in)"
    }
    else {
        $runAsLabel = "$currentUser (S4U, runs whether logged in or not)"
    }
}

$settings = New-ScheduledTaskSettingsSet `
    -AllowStartIfOnBatteries `
    -DontStopIfGoingOnBatteries `
    -StartWhenAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Hours 2) `
    -MultipleInstances IgnoreNew
# endregion

# ============================================================================
# region  Register Task
# ============================================================================
Write-Host ''
Write-Host '  =================================================================' -ForegroundColor DarkCyan
Write-Host '   Register Discovery Scheduled Task' -ForegroundColor Cyan
Write-Host '  =================================================================' -ForegroundColor DarkCyan
Write-Host "   Task Name : $TaskName" -ForegroundColor White
Write-Host "   Folder    : $TaskFolder" -ForegroundColor White
Write-Host "   Trigger   : $TriggerType $(if ($TriggerType -eq 'Hourly') { "every ${RepeatIntervalMinutes}min" } else { "at $TimeOfDay" })" -ForegroundColor White
Write-Host "   Script    : $scriptPath" -ForegroundColor White
Write-Host "   Args     : $scriptArgs" -ForegroundColor White
Write-Host "   Wrapper  : $(if ($wrapperArgs -match 'Invoke-DiscoveryTask') { 'Invoke-DiscoveryTask.ps1 (signed, -File)' } elseif ($wrapperArgs -match 'EncodedCommand') { '-EncodedCommand (legacy)' } else { 'direct' })" -ForegroundColor DarkGray
Write-Host "   Output    : $OutputPath" -ForegroundColor White
Write-Host "   Logs      : $logDir" -ForegroundColor White
Write-Host "   Run As    : $runAsLabel" -ForegroundColor White
Write-Host "   RunNow    : $RunNow" -ForegroundColor $(if ($RunNow) { 'Green' } else { 'DarkGray' })
Write-Host '  =================================================================' -ForegroundColor DarkCyan
Write-Host ''

$registered = $false
try {
    Register-ScheduledTask `
        -TaskName $TaskName `
        -TaskPath $TaskFolder `
        -Action $taskAction `
        -Trigger $trigger `
        -Principal $principal `
        -Settings $settings `
        -Force `
        -ErrorAction Stop | Out-Null
    $registered = $true
}
catch {
    if ($UseSystemVault -or $isAdmin) {
        Write-Error "Failed to register task as SYSTEM: $_"
        return
    }
    # S4U may fail at registration time (e.g., MS accounts). Fall back to Interactive.
    Write-Host "  S4U registration failed. Falling back to Interactive (runs when logged in)..." -ForegroundColor Yellow
    $principal = New-ScheduledTaskPrincipal -UserId $currentUser -LogonType Interactive -RunLevel Limited
    try {
        Register-ScheduledTask `
            -TaskName $TaskName `
            -TaskPath $TaskFolder `
            -Action $taskAction `
            -Trigger $trigger `
            -Principal $principal `
            -Settings $settings `
            -Force `
            -ErrorAction Stop | Out-Null
        $registered = $true
        Write-Host "  Note: task will only run when $currentUser is logged in." -ForegroundColor Yellow
    }
    catch {
        Write-Error "Failed to register scheduled task: $_"
        return
    }
}

if ($registered) {
    Write-Host "  Task '$TaskName' registered successfully." -ForegroundColor Green
    Write-Host "  Output dir : $OutputPath" -ForegroundColor White
    Write-Host "  Log dir    : $logDir" -ForegroundColor White
    Write-Host ''
    Write-Host '  -- Verify these are correct before running --' -ForegroundColor DarkCyan
    Write-Host "  Script : $scriptPath" -ForegroundColor Gray
    Write-Host "  Args   :$scriptArgs" -ForegroundColor Gray
    Write-Host "  Run as : $(if ($UseSystemVault) { 'SYSTEM (LocalMachine vault)' } else { $currentUser })" -ForegroundColor $(if ($UseSystemVault) { 'Green' } else { 'Gray' })
    Write-Host ''
    Write-Host '  Each run writes a timestamped log to:' -ForegroundColor White
    Write-Host "    $logDir" -ForegroundColor Cyan
    Write-Host '  View latest log after a run:' -ForegroundColor White
    Write-Host "    Get-ChildItem '$logDir' | Sort-Object LastWriteTime -Descending | Select-Object -First 1 | Get-Content" -ForegroundColor Gray
    Write-Host ''

    if ($RunNow) {
        if ($UsePowerShellCore) {
            Write-Host '  -RunNow specified — executing the registered PowerShell Core task command...' -ForegroundColor Yellow
            $process = Start-Process -FilePath $taskExecutable -ArgumentList $wrapperArgs -Wait -PassThru -NoNewWindow
            if ($process.ExitCode -ne 0) { throw "Discovery failed during -RunNow with exit code $($process.ExitCode). See the task log." }
            Write-Host "  RunNow complete. Check output: $OutputPath" -ForegroundColor Green
        }
        else {
        # Start transcript so RunNow also leaves a log
        $runLogFile = Join-Path $logDir "${TaskName}_$(Get-Date -Format yyyyMMdd_HHmmss)-$([guid]::NewGuid().ToString('N')).log"
        Start-Transcript -Path $runLogFile -Force | Out-Null

        Write-Host '  -RunNow specified — executing discovery now (in this console)...' -ForegroundColor Yellow
        Write-Host '  =================================================================' -ForegroundColor DarkCyan
        Write-Host ''

        # Execute the SAME script directly so user sees all output live
        $runArgs = @{}
        $previousVaultScope = $env:WUG_VAULT_SCOPE
        try {
            $env:WUG_VAULT_SCOPE = if ($UseSystemVault) { 'LocalMachine' } else { 'CurrentUser' }
            if ($Mode -eq 'Provider') {
                if ($Target) {
                    # Azure/OCI accept a single string via alias; all others accept string[]
                    $singleTargetProviders = @('Azure', 'OCI')
                    $runArgs['Target'] = if ($singleTargetProviders -contains $Provider) { $Target[0] } else { $Target }
                }
                if ($Action)     { $runArgs['Action']     = $Action }
                if ($loadMasterWUGAction -or $gcpWUGAction -or $azureWUGAction -or $proxmoxWUGAction) {
                    $runArgs['WUGRestCredentialId'] = if ($gcpWUGAction -or $azureWUGAction -or $proxmoxWUGAction) { $WUGRestCredentialId[0] } else { $WUGRestCredentialId }
                }
                if ($azureWUGAction) { $runArgs['ConfirmSubscriptionVisibility'] = $true }
                if ($PSBoundParameters.ContainsKey('ApiPort')) { $runArgs['ApiPort'] = $ApiPort }
                elseif ($loadMasterWUGAction) { $runArgs['ApiPort'] = $LoadMasterApiPort }
                if ($Provider -eq 'Proxmox' -and $ProxmoxPinnedCertificateSha256) { $runArgs['PinnedCertificateSha256'] = $ProxmoxPinnedCertificateSha256 }
                if ($Provider -eq 'Azure' -and $AzureSubscriptionFilter) { $runArgs['SubscriptionFilter'] = $AzureSubscriptionFilter }
                if ($Provider -eq 'OCI' -and $OCIRegion) { $runArgs['Region'] = $OCIRegion }
                if ($Provider -eq 'UniFi' -and $PSBoundParameters.ContainsKey('UniFiMaxDevicesPerSite')) { $runArgs['MaxDevicesPerSite'] = $UniFiMaxDevicesPerSite }
                if ($strictProviderPush) {
                    $runArgs['RequireCompletePush'] = $true
                }
                if ($WUGServer)  { $runArgs['WUGServer']  = $WUGServer }
                if ($IncludeProtect) { $runArgs['IncludeProtect'] = $true }
                if ($UseSeparateProtectKey) { $runArgs['UseSeparateProtectKey'] = $true }
                if ($Provider -eq 'ConfigDrift') {
                    foreach ($option in $configDriftOptions.Values) { $runArgs[$option.Name] = $option.Value }
                }
                foreach ($option in $certificateOptions.Values) { $runArgs[$option.Name] = $option.Value }
                foreach ($option in $providerTuningOptions.Values) { $runArgs[$option.Name] = $option.Value }
                if ($AllowApiKeyInMonitorLibrary) { $runArgs['AllowApiKeyInMonitorLibrary'] = $true }
                foreach ($name in @('RequiredVpnTunnels', 'RequiredHaMembers', 'RequiredLicenseStatuses')) {
                    $values = Get-Variable -Name $name -ValueOnly
                    if ($values) { $runArgs[$name] = $values }
                }
                if ($AuthMethod) {
                    if ($Provider -in @('CUCM', 'CiscoWLC', 'NetworkNeighbors')) {
                        $snmpVer = switch ($AuthMethod) { 'SnmpV1' { 1 } 'SnmpV2' { 2 } 'SnmpV3' { 3 } default { throw 'Invalid SNMP authentication method.' } }
                        $runArgs['SnmpVersion'] = $snmpVer
                    }
                    else {
                        $runArgs['AuthMethod'] = $AuthMethod
                    }
                }
                if ($SnmpProfile) { $runArgs['SnmpProfile'] = $SnmpProfile }
                $runArgs['OutputPath']     = $OutputPath
                $runArgs['NonInteractive'] = $true
                $script:discoveryRunNowErrors = 0
                & $providerScripts[$Provider] @runArgs 2>&1 | ForEach-Object {
                    if ($_ -is [System.Management.Automation.ErrorRecord]) {
                        $script:discoveryRunNowErrors++
                        Write-Error -ErrorRecord $_ -ErrorAction Continue
                    }
                    else { $_ }
                }
                if ($script:discoveryRunNowErrors) { throw 'Discovery emitted errors during -RunNow; see the transcript for details.' }
            }
            elseif ($Mode -eq 'Runner') {
                $runArgs['NonInteractive'] = $true
                if ($OutputPath) { $runArgs['OutputPath'] = $OutputPath }
                if ($IncludeProtect) { $runArgs['IncludeProtect'] = $true }
                if ($UseSeparateProtectKey) { $runArgs['UseSeparateProtectKey'] = $true }
                if ($PushToWUG) { $runArgs['PushToWUG'] = $true }
                if ($PushToWUG -and $AllowApiKeyInMonitorLibrary) { $runArgs['AllowApiKeyInMonitorLibrary'] = $true }
                if (($PushToWUG -or $ConfigDriftFromWUGGroup) -and $WUGServer) { $runArgs['WUGServer'] = $WUGServer }
                if ($RunnerProviders) {
                    foreach ($rp in $RunnerProviders) {
                        $runArgs["Run$rp"] = $true
                    }
                }
                foreach ($name in @('AWSRegion', 'AzureTarget', 'AzureSubscriptionFilter', 'CertificatesTarget', 'CiscoWLCTarget', 'ConfigDriftTarget', 'CUCMTarget', 'DockerTarget', 'F5Target', 'FortinetTarget', 'GCPTarget', 'HyperVTarget', 'LoadMasterTarget', 'NutanixTarget', 'OCITarget', 'OCIRegion', 'ProxmoxTarget', 'VMwareTarget', 'WindowsAttributesTarget', 'WindowsDiskIOTarget', 'LinuxTarget', 'MSClusterTarget', 'MSSQLTarget', 'NetworkNeighborsTarget', 'NvidiaSmiTarget', 'RedfishTarget', 'UniFiTarget', 'RequiredVpnTunnels', 'RequiredHaMembers', 'RequiredLicenseStatuses')) {
                    $targets = Get-Variable -Name $name -ValueOnly
                    if ($targets) { $runArgs[$name] = $targets }
                }
                foreach ($name in $configDriftOptions.Keys) { $runArgs[$name] = $configDriftOptions[$name].Value }
                foreach ($name in $certificateOptions.Keys) { $runArgs[$name] = $certificateOptions[$name].Value }
                foreach ($name in $providerTuningOptions.Keys) { $runArgs[$name] = $providerTuningOptions[$name].Value }
                if ($PSBoundParameters.ContainsKey('DockerApiPort')) { $runArgs.DockerApiPort = $DockerApiPort }
                if ($ProxmoxPinnedCertificateSha256) { $runArgs.ProxmoxPinnedCertificateSha256 = $ProxmoxPinnedCertificateSha256 }
                if ($ProxmoxWUGRestCredentialId) { $runArgs.ProxmoxWUGRestCredentialId = $ProxmoxWUGRestCredentialId }
                foreach ($name in @('F5ApiPort', 'FortinetApiPort', 'LoadMasterApiPort', 'NutanixApiPort', 'ProxmoxApiPort', 'RedfishApiPort', 'UniFiApiPort', 'VMwareApiPort')) {
                    if ($PSBoundParameters.ContainsKey($name)) { $runArgs[$name] = Get-Variable -Name $name -ValueOnly }
                }
                if ($PSBoundParameters.ContainsKey('UniFiMaxDevicesPerSite')) { $runArgs.UniFiMaxDevicesPerSite = $UniFiMaxDevicesPerSite }
                if ($LoadMasterAuthMethod) { $runArgs.LoadMasterAuthMethod = $LoadMasterAuthMethod }
                if ($LoadMasterWUGRestCredentialId) { $runArgs.LoadMasterWUGRestCredentialId = $LoadMasterWUGRestCredentialId }
                if ($GCPWUGRestCredentialId) { $runArgs.GCPWUGRestCredentialId = $GCPWUGRestCredentialId }
                if ($AzureWUGRestCredentialId) { $runArgs.AzureWUGRestCredentialId = $AzureWUGRestCredentialId }
                if ($AzureConfirmSubscriptionVisibility) { $runArgs.AzureConfirmSubscriptionVisibility = $true }
                if ($SnmpProfile) { $runArgs.SnmpProfile = $SnmpProfile }
                $script:discoveryRunNowErrors = 0
                & $runnerScript @runArgs 2>&1 | ForEach-Object {
                    if ($_ -is [System.Management.Automation.ErrorRecord]) {
                        $script:discoveryRunNowErrors++
                        Write-Error -ErrorRecord $_ -ErrorAction Continue
                    }
                    else { $_ }
                }
                if ($script:discoveryRunNowErrors) { throw 'Discovery emitted errors during -RunNow; see the transcript for details.' }
            }
        }
        finally {
            $env:WUG_VAULT_SCOPE = $previousVaultScope
            Stop-Transcript | Out-Null
        }

        Write-Host ''
        Write-Host '  =================================================================' -ForegroundColor DarkCyan
        Write-Host '  RunNow complete. Check output:' -ForegroundColor Green
        Write-Host "    $OutputPath" -ForegroundColor Cyan
        Write-Host "  Log written to:" -ForegroundColor White
        Write-Host "    $runLogFile" -ForegroundColor Cyan
        Write-Host ''
        }
    }
    else {
        Write-Host '  Verify with:' -ForegroundColor White
        Write-Host "    Get-ScheduledTask -TaskPath '$TaskFolder\' | Format-Table TaskName, State" -ForegroundColor Gray
        Write-Host ''
        Write-Host '  Run it now (test):' -ForegroundColor White
        Write-Host "    .\Register-DiscoveryScheduledTask.ps1 -Mode $Mode $(if($Provider){"-Provider $Provider "})$(if($Target){"-Target '$($Target -join "','")' "})$(if($Action){"-Action $Action "})-RunNow" -ForegroundColor Gray
        Write-Host ''
        Write-Host '  Or via Task Scheduler:' -ForegroundColor White
        Write-Host "    Start-ScheduledTask -TaskName '$TaskName' -TaskPath '$TaskFolder\'" -ForegroundColor Gray
        Write-Host ''
        Write-Host '  View last log:' -ForegroundColor White
        Write-Host "    Get-ChildItem '$logDir' | Sort-Object LastWriteTime -Descending | Select-Object -First 1 | Get-Content" -ForegroundColor Gray
        Write-Host ''
    }
}
# endregion

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBaN8NGrOGCes3O
# /RJbN7ozct2wAqg4HD1fzhKT5nZwE6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCCy
# V7J8kAKWDnldovatgvI2wKfms1s1qCz0FtvwCPH9gzANBgkqhkiG9w0BAQEFAASC
# AgAxj6/NBOMXyZUdTr4tY/EkYsO3aliqMeD38n4/mmop0kPcxAQCqHxGV7l9b5Hz
# MLWJ8jHbPxVC6sXvzRqkBJ7BmukVmYtK+OVdcpBEpUYykZBuv2BtuLVXUgXETx2N
# pL7S2AvAfSa/dq+hs99trWBEomlZcZ1q/VAGrAI09JimfnMOYAm/pMw9++7p4avf
# UBt326dpmEXUNVuCc3qC4cVR5PAiU4/6LmdfIkum5/kPOdMdeZexbWQom1UQS9h4
# X1uDmwOf9ohXu/f+/Yw3XLc//5RH0W3eHphtGmu9bPuou4W5yk/VOvE5Z+YYFtr3
# i+22nvkXUWVKUFPXAc1epEyl/a3+BFUjC9KzIqRCRq0RMOVkKYjWOFWbw6lvwxK7
# sWmireJ3ZAvTmq/Mz1zqxXw3Y/blJnz4vlEzl+2SRlOOyLmHEaMO68igkcW8FIFv
# 1xEMVNjNi3+d+a1IoNni20DXbqomq/+Yia8FDC76BVk9vVKZNcyodtBQNilt9NYg
# LsFUS+qp9GRqyLqxMeQbpvkFA+uxFKCWTt0OXZAFEyRU51Xz/EsCFShHY60Y+fuc
# u0B75pA8u3RTwv6xfBzTmELMGJNGPnyX6yw5cAuNRhG8BQEXCdL/0x3JEAuaizwl
# A6cCE/RJt0W/IzvoGpfI8rpwzvkOWwjECZ1Dg95cFAQRwKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTExNjUyNTBaMC8GCSqGSIb3DQEJBDEiBCDzQDvxqI25
# 4dmLgVu/JQ9u6mMGd/JF/IPT1Fu0vyaVBjANBgkqhkiG9w0BAQEFAASCAgCPzRv1
# /s+xmWxFOI6ug70YkzBpJvr/JbstAIYxg8mL6hxTC13fZvBgY4i39ZLSurWIBuJT
# WQ95MBr/sFbbA+aBDMbmlww2Scj+T1MYePxlSQABjgJmFwgLrTp7PdDfiw8euAAV
# m93mfbvRBc5t56VRrDw5wKFqWYKnEjYvjw1WmpakFZ5jZ6gkw+LyHAKkvzVgN8QM
# 1ndxNSv7W5HkKTnXH+GYGAgp2hoBP5bR7CiLLzLj35v38qspTJvRx0hFwK2fsU3y
# icGztQht5fP7dowvtlyGwJS9aNmGqWaigLK596hdS1QonYCPd/+bWV+avID6lSDm
# TLWpFItU7Z1errg0QHKGSLMZY/oDM4wMmIyV4bpnlE0OgnGj4X/0+mSnW2YJilfp
# RSyhr8+xcI0DUM7FUxmxZbWfevX4Zpe9/33EI2gZJIYV3XB+sxXrDONXOUEekSdi
# eazdpfzOGgW7H7kP+8IckYjaUITONlbayl2kJ7zQ0XNSXvPsGRhMKqUBi96fWK2a
# 1L5/Ht+A6H7ktxGiTheIhS6xZUpJDDp7klEE4iSdB3+PwmbABhJiW2UhtYB3DAc2
# 0/tr9Fklin8Z2YISqLCVt7LM6zPoDUzLemUAJ6YyDu2D5IxswyGEbtDFgw456FNp
# ejfel51qmfZMt1RqZW/yfozpcQFWlAjGu4E9sA==
# SIG # End signature block
