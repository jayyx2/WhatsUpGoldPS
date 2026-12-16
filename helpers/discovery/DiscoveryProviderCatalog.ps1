function Get-DiscoveryProviderCatalog {
    $names = @(
        'Certificates', 'CiscoWLC', 'ConfigDrift', 'CUCM', 'Docker', 'F5',
        'Fortinet', 'Linux', 'MSCluster', 'MSSQL', 'NetworkNeighbors',
        'NvidiaSmi', 'Redfish', 'UniFi', 'WindowsAttributes', 'WindowsDiskIO',
        'AWS', 'Azure', 'Bigleaf', 'GCP', 'HyperV', 'LoadMaster', 'Nutanix',
        'OCI', 'Proxmox', 'VMware'
    )
    $builtInNames = @($names)
    $wizard = Get-DiscoveryWizardProviderCatalog
    foreach ($name in $wizard.Keys) {
        if ($name -notin $names) { $names += $name }
    }
    $catalog = [ordered]@{}
    foreach ($name in $names) {
        if (-not $wizard.Contains($name)) { throw "Wizard metadata is missing for discovery provider '$name'." }
        foreach ($flag in @('SupportsStrictPush', 'UsesSnmpProfile')) {
            if ($wizard[$name].ContainsKey($flag) -and $wizard[$name][$flag] -isnot [bool]) {
                throw "$flag for discovery provider '$name' must be a Boolean."
            }
        }
        $catalogStrictPush = $name -notin $builtInNames -and $wizard[$name].SupportsStrictPush -eq $true
        $catalog[$name] = @{
            Script = "Setup-$name-Discovery.ps1"
            RunnerToggle = "Run$name"
            BuiltIn = $name -in $builtInNames
            RunnerTarget = if ($name -eq 'AWS') { 'AWSRegion' } elseif ($name -eq 'Bigleaf') { $null } else { "${name}Target" }
            RunnerScalarTarget = $name -in @('Azure', 'Bigleaf', 'OCI', 'UniFi', 'VMware')
            RunnerExtraOptions = switch ($name) {
                'Azure' { @{ AzureSubscriptionFilter = 'SubscriptionFilter' } }
                'OCI' { @{ OCIRegion = 'Region' } }
                default { @{} }
            }
            RunnerApiPort = if ($name -in @('Docker', 'F5', 'Fortinet', 'LoadMaster', 'Nutanix',
                'Proxmox', 'Redfish', 'UniFi', 'VMware')) { "${name}ApiPort" } else { $null }
            RunnerDefaultApiPort = $name -in @('Docker', 'LoadMaster')
            UsesSnmpProfile = $name -in @('CiscoWLC', 'CUCM', 'NetworkNeighbors') -or $wizard[$name].UsesSnmpProfile -eq $true
            RunnerPush = $catalogStrictPush -or $name -in @('Certificates', 'CiscoWLC', 'ConfigDrift', 'CUCM', 'Docker', 'F5',
                'Fortinet', 'Linux', 'MSCluster', 'MSSQL', 'NetworkNeighbors', 'NvidiaSmi', 'Redfish',
                'UniFi', 'WindowsAttributes', 'WindowsDiskIO', 'AWS', 'Azure', 'Bigleaf', 'GCP',
                'HyperV', 'LoadMaster', 'Nutanix', 'Proxmox', 'VMware')
            PerTarget = $name -in @('CiscoWLC', 'F5', 'Fortinet', 'Redfish', 'UniFi')
            OutputPrefix = if ($name -in @('CiscoWLC', 'UniFi')) { 'controller' }
                elseif ($name -eq 'Redfish') { 'bmc' }
                elseif ($name -in @('F5', 'Fortinet')) { 'target' }
                else { $null }
            SkipDashboardDeployment = $name -in @('AWS', 'Azure', 'Bigleaf', 'CiscoWLC', 'CUCM',
                'Docker', 'F5', 'Fortinet', 'GCP', 'HyperV', 'LoadMaster', 'MSCluster', 'MSSQL',
                'Nutanix', 'NvidiaSmi', 'OCI', 'VMware', 'WindowsAttributes', 'WindowsDiskIO')
            AlwaysSkipDashboardDeployment = $name -eq 'Proxmox'
            StrictProviderPush = $catalogStrictPush -or $name -in @('AWS', 'Azure', 'Bigleaf', 'GCP', 'Linux', 'NetworkNeighbors',
                'Nutanix', 'NvidiaSmi', 'OCI', 'Proxmox', 'Redfish', 'VMware', 'WindowsAttributes', 'WindowsDiskIO')
            StrictRunnerPush = $catalogStrictPush -or $name -in @('AWS', 'Bigleaf', 'Linux', 'NetworkNeighbors', 'NvidiaSmi',
                'Nutanix', 'Redfish', 'VMware', 'WindowsAttributes', 'WindowsDiskIO')
            Wizard = $wizard[$name]
            SpecialActions = @(switch ($name) {
                'Azure' { 'MetricsDashboard'; 'TestCredential' }
                'CiscoWLC' { 'ExportToWUG' }
                'Linux' { 'Validate' }
                'NvidiaSmi' { 'Validate' }
                'LoadMaster' { 'PlanWUGDevices'; 'MatchWUGDevices'; 'ReconcileHealth' }
            })
        }
        $catalog[$name].Wizard.Script = $catalog[$name].Script
    }
    foreach ($name in $wizard.Keys) {
        if (-not $catalog.Contains($name)) { throw "Discovery provider '$name' is missing from the catalog." }
    }
    return $catalog
}

function Get-DiscoveryTuningOptionCatalog {
    foreach ($entry in @(
        @('NetworkNeighborsProtocols', 'Protocols', 'NetworkNeighbors'), @('NetworkNeighborsSnmpPort', 'SnmpPort', 'NetworkNeighbors'),
        @('NetworkNeighborsUseSsh', 'UseSsh', 'NetworkNeighbors'), @('NetworkNeighborsSshCredentialName', 'SshCredentialName', 'NetworkNeighbors'),
        @('RedfishNoDeepWalk', 'NoDeepWalk', 'Redfish'), @('RedfishWalkMaxResources', 'WalkMaxResources', 'Redfish'),
        @('LinuxSshCredentialName', 'SshCredentialName', 'Linux'), @('LinuxSshPort', 'SshPort', 'Linux'),
        @('LinuxTimeoutSeconds', 'TimeoutSeconds', 'Linux'), @('LinuxDiskWarnPercent', 'DiskWarnPercent', 'Linux'),
        @('LinuxDiskFailPercent', 'DiskFailPercent', 'Linux'), @('LinuxPatchWarnDays', 'PatchWarnDays', 'Linux'),
        @('LinuxPatchFailDays', 'PatchFailDays', 'Linux'), @('LinuxAllowedPort', 'AllowedPort', 'Linux'),
        @('AWSIncludeCostAndQuota', 'IncludeCostAndQuota', 'AWS'), @('AWSCostReportPath', 'CostReportPath', 'AWS'), @('AWSUnitPrice', 'UnitPrice', 'AWS'),
        @('AzureIncludeCostAndQuota', 'IncludeCostAndQuota', 'Azure'), @('AzureQuotaLocation', 'QuotaLocation', 'Azure'),
        @('AzureCostReportPath', 'CostReportPath', 'Azure'), @('AzureUnitPrice', 'UnitPrice', 'Azure'), @('AzureMetricsTimespan', 'MetricsTimespan', 'Azure'),
        @('AzureMaxPerformanceMonitorsPerDevice', 'MaxPerformanceMonitorsPerDevice', 'Azure'),
        @('ConfigDriftSshCredentialName', 'SshCredentialName', 'ConfigDrift'), @('ConfigDriftSshPort', 'SshPort', 'ConfigDrift'),
        @('ConfigDriftTimeoutSeconds', 'TimeoutSeconds', 'ConfigDrift'), @('ConfigDriftIgnorePattern', 'IgnorePattern', 'ConfigDrift'),
        @('ConfigDriftUseGolden', 'UseGolden', 'ConfigDrift'), @('ConfigDriftFromWUGGroup', 'FromWUGGroup', 'ConfigDrift'),
        @('ConfigDriftUpdateBaseline', 'UpdateBaseline', 'ConfigDrift'), @('ConfigDriftApproveBaseline', 'ApproveBaseline', 'ConfigDrift'),
        @('MSClusterCounterClass', 'CounterClass', 'MSCluster'), @('MSClusterMaxPerfMonitorsPerNode', 'MaxPerfMonitorsPerNode', 'MSCluster'),
        @('MSClusterIncludeClusterPerformanceCounters', 'IncludeClusterPerformanceCounters', 'MSCluster'),
        @('MSSQLExcludeDatabase', 'ExcludeDatabase', 'MSSQL'), @('MSSQLExcludeInstance', 'ExcludeInstance', 'MSSQL'),
        @('MSSQLIncludeCounter', 'IncludeCounter', 'MSSQL'), @('MSSQLIncludeInstanceCounter', 'IncludeInstanceCounter', 'MSSQL'),
        @('WindowsAttributesIncludeAttribute', 'IncludeAttribute', 'WindowsAttributes'),
        @('WindowsDiskIODiskType', 'DiskType', 'WindowsDiskIO'), @('WindowsDiskIOIncludeCounter', 'IncludeCounter', 'WindowsDiskIO'),
        @('WindowsDiskIOExcludeInstance', 'ExcludeInstance', 'WindowsDiskIO'),
        @('ConfigDriftProfile', 'Profile', 'ConfigDrift'), @('ConfigDriftCommand', 'Command', 'ConfigDrift'),
        @('ConfigDriftPolicyPack', 'PolicyPack', 'ConfigDrift'), @('ConfigDriftStorePath', 'StorePath', 'ConfigDrift'),
        @('CertificatesUseWUGDevices', 'UseWUGDevices', 'Certificates'), @('CertificatesPorts', 'Ports', 'Certificates'),
        @('CertificatesConnectTimeoutMs', 'ConnectTimeoutMs', 'Certificates'), @('CertificatesWarningDays', 'WarningDays', 'Certificates'),
        @('CertificatesCriticalDays', 'CriticalDays', 'Certificates'), @('CertificatesAlertDays', 'AlertDays', 'Certificates')
    )) {
        [pscustomobject]@{ RunnerParameter = $entry[0]; SetupParameter = $entry[1]; Provider = $entry[2] }
    }
}

function Assert-DiscoveryProviderInputs {
    param(
        [System.Collections.IDictionary]$Catalog,
        [string[]]$Providers,
        [hashtable]$ProviderTargets,
        [hashtable]$ProviderOptions,
        [string[]]$NamedParameters
    )

    foreach ($name in $Providers) {
        if ([string]::IsNullOrWhiteSpace($name) -or -not $Catalog.Contains($name)) { throw "Unknown discovery provider '$name'." }
    }
    foreach ($inputs in @($ProviderTargets, $ProviderOptions)) {
        if (-not $inputs) { continue }
        foreach ($name in $inputs.Keys) {
            if (-not $Catalog.Contains($name) -or $name -notin $Providers) {
                throw "Provider inputs require an explicitly selected catalog provider: '$name'."
            }
            if ($Catalog[$name].BuiltIn -or $Catalog[$name].RunnerToggle -in $NamedParameters) {
                throw "Use the named parameters for existing provider '$name'."
            }
        }
    }
    if ($ProviderOptions) {
        foreach ($name in $ProviderOptions.Keys) {
            if ($ProviderOptions[$name] -isnot [System.Collections.IDictionary]) {
                throw "Provider options for '$name' must be a hashtable."
            }
            $allowed = @(Get-DiscoveryTuningOptionCatalog | Where-Object { $_.Provider -eq $name })
            foreach ($key in $ProviderOptions[$name].Keys) {
                $mapping = @($allowed | Where-Object { $_.RunnerParameter -eq $key })
                if ($mapping.Count -ne 1 -or $mapping[0].SetupParameter -in @(
                    'Action', 'Target', 'OutputPath', 'PlanOutputPath', 'NonInteractive',
                    'WUGServer', 'WUGRestCredentialId', 'RequireCompletePush',
                    'ConfirmSubscriptionVisibility', 'PinnedCertificateSha256', 'Credential',
                    'AuthMethod', 'AllowApiKeyInMonitorLibrary'
                )) { throw "Option '$key' is not permitted for provider '$name'." }
            }
        }
    }
}

function Get-DiscoveryWizardProviderCatalog {
$providerDefs = [ordered]@{
    AWS      = @{
        Label       = 'Amazon Web Services (AWS)'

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
    return $providerDefs
}

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCBNG4TgiaVzSCNQ
# pSKsE70kVy1TmBvRT0eiBpgt/fJQu6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCDR
# nYlnC2vjI7ecGLPMcZR3BfCFc9mCi9lEZKdgUINjaTANBgkqhkiG9w0BAQEFAASC
# AgBxxynszVTT2iXotCcGJNkuHeDyOUjsu7etBEPvewviHkA+XbdWzG+zRVUrLvO8
# VdUY2nHqks3TuqZk1ku4LEgfGKICvjuEmdAW3A7U7WDD/r4Kf9ebFpfaGlXm/2km
# smm7COz53b2sTaolAOoktiMhc7br92uPxk5vIo1E4Y/Wb5VSoeqvPO/IX/NHdUnP
# VGxlvCQUYLHOwKoUvqHYAdBVl1hUMc1ihaUoE5cGe0j6YCNbZeCiI5E3v9mtImEC
# qRPDBPxZZh4Ko0WyACa9ibtMiQzt4w8qbWz/VTPoatYFlZVz+BePk6+hY0bBdCeO
# HXiUCH8D2Mh20g8esYNy9xRBH+SNeEDjwkNARAn1KwP91e9djkZ2x1fkVlomegzB
# OHg+YN11LEVmSNOBwLCbqikL4jM6PiVoCmDiJHECPXaFe56/mGEJJc/a3FAfzOeT
# n4I+ZQI/kz5uvzevlnXMnIfphNECvKKLp43jHVyQyymDC1/vMS1F1kT17HGWDrCI
# HXpnyY/SIvP66/DpVcW6kdZZU2b3m1RcNCaBULS0QtDBZfV5C5FdJdVJaklqpKzI
# A6RlI1+Z9qXE5eiiyLnHI+oyoDkMINv2eI10bzuwdkkjg8CkalQkVbW2pKTlIg+I
# 9o9Cvf6Z4EUJ2iJuxtlQyW5+hEZ2klpKUE1JY/aIv0+7MaGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTQwMjQzMjNaMC8GCSqGSIb3DQEJBDEiBCCvIwWNc9Mm
# Uee1mTco19EbQAA2ypJee1AO/0z+Dnq2hzANBgkqhkiG9w0BAQEFAASCAgBRy7AH
# QqPR6n6SCwJUYXcohD3i6VR5D5mYRt56WOqIYFRdMIhlkKe4y0uLi1W9Xq4N0hJG
# O0KYyO521WzfYWnVOYuIm6VM5lNpIV1dDcPhkNn7z+be8amTlqouAkx2ssJLB5KK
# fcJlOXPlZYgb6ShI85sgY04bUpjtHr+QdVKbFtpN7RtYKS8rVouU7FsI/mLcdPo9
# 6L3qklufMOtRj0OhGy4IAiDSZA9RwB0Eo/rqLUm5deQV+Iu+Rfogwm/erpoBUtvI
# 5m80j75HQNDQzYtGQaaI73XfKO/FZOlLYdDuTPnutNjKjzXXYmfInT6N4yvWF+Kt
# uxdJChuhG1wTkx23FzaMiFIXsothNSRywht6uoe87X2a7rOG7XMI9kDOFF6NtFcs
# cIaO0hYGVq40anGESVZRC0CmTyzsPUjGX2DLIVxNP0DBYLyULHt21AEDCdop4A12
# AMtN3QLOgFBlfco2Ib3R+YgR+6kwE3sCKk2HhlzhKTkw81p3Jdwk4XRik+tnd7Ah
# eur+KxMBLKIXFxHrh5rku5imaSeBIhx0mThIWM/HLTt0jEn7vyLAsbHi77wCDfCG
# 0DVNLHpeOVtUH0ZuhIncXd7dLUZd5m3So0ukaPnH8mWL2QrWDG7O5Mh4PjBDRWGB
# PFUiVqzv2VI6U0lGPh5wSD5n9TLDQkRDfd//uw==
# SIG # End signature block
