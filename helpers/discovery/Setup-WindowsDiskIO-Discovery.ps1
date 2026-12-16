<#
.SYNOPSIS
    Discovers physical disk instances on Windows devices and creates WMI Formatted
    performance monitors in WhatsUp Gold for disk IO metrics.

.DESCRIPTION
    This helper connects to Windows servers via WMI (Get-WmiObject) to enumerate
    physical disk instances from Win32_PerfFormattedData_PerfDisk_PhysicalDisk.
    For each unique disk instance found, it creates WmiFormatted performance monitors
    in the WhatsUp Gold library (if they do not already exist) and assigns them to
    the applicable devices.

    Physical disk instances in WMI can vary per machine (e.g., "0 C:", "1 D:",
    "2 D:" on different servers). This script scans each device to discover the
    actual instances present, creates one library monitor per unique
    class+property+instance combination, and reuses that monitor across all devices
    that share the same instance.

    Monitors created per disk instance:
      - Disk Reads/sec
      - Disk Writes/sec
      - Disk Transfers/sec (Total IOPS)
      - Disk Read Bytes/sec
      - Disk Write Bytes/sec
      - Disk Bytes/sec (Total Throughput)
      - Avg. Disk Queue Length
      - Pct Disk Time

    Prerequisites:
      1. WhatsUpGoldPS module loaded and connected (Connect-WUGServer)
      2. WMI/DCOM or WinRM access to target Windows servers
      3. Credentials with admin access on target servers

.PARAMETER DeviceId
    One or more WUG device IDs to scan. When omitted, devices are resolved
    automatically from a Windows device group (see DeviceGroupSearch).

.PARAMETER Credential
    One or more PSCredentials for WMI access to the target Windows servers.
    Multiple credentials are tried in order per device -- if the first fails
    with an access-denied error the next is attempted. If omitted, credentials
    are resolved from the DPAPI discovery vault. The vault prompts for one
    credential on first run, and you can add more via the interactive prompt.

.PARAMETER DeviceGroupSearch
    Search string used to find a WUG device group containing Windows devices.
    The script searches for a group matching this name, then pulls only those
    devices. Default: 'Windows Infrastructure'. Set to '' to skip group-based filtering.

.PARAMETER DeviceGroupId
    Explicit WUG device group ID. Overrides DeviceGroupSearch. Default: unset.

.PARAMETER WindowsOnly
    When enabled (default), only devices whose role contains 'Windows' are
    scanned. This prevents wasting time trying WMI against Linux boxes,
    switches, etc. Set -WindowsOnly:$false to scan all devices in the group.

.PARAMETER ExcludeInstance
    Array of instance name patterns to skip (e.g., '_Total'). Default: @('_Total').
    Use @() to include _Total.

.PARAMETER DiskType
    Which WMI disk class to query. Default: 'Physical'.
      Physical -- Win32_PerfFormattedData_PerfDisk_PhysicalDisk (raw hardware disks: 0, 1, 2...)
      Logical  -- Win32_PerfFormattedData_PerfDisk_LogicalDisk  (drive letters: C:, D:, E:...)
    Physical disks show hardware-level IO; Logical disks show per-volume IO.

.PARAMETER IncludeCounter
    Array of counter names to create monitors for. Default: DiskTransfersPersec
    (total IOPS). Use 'All' to include all 8 counters.
    Valid values: All, DiskReadsPersec, DiskWritesPersec, DiskTransfersPersec,
    DiskReadBytesPersec, DiskWriteBytesPersec, DiskBytesPersec,
    AvgDiskQueueLength, PercentDiskTime.

.PARAMETER PollingIntervalMinutes
    Polling interval for assigned monitors. Default: 5.

.PARAMETER WmiTimeout
    WMI query timeout in seconds. Default: 10.

.PARAMETER NamePrefix
    Prefix for monitor display names. Default: 'PhysDisk'.

.PARAMETER Action
    What to do with discovery results. When specified, skips the interactive menu.
    Valid values: PushToWUG, ExportJSON, ExportCSV, ShowTable, Dashboard, DashboardAndPush, None.
    Strict PushToWUG resolves each explicit target by exact WUG network address.

.PARAMETER Target
    Windows host(s) to scan via WMI -- IP address or FQDN. Accepts multiple values.
    Enables standalone mode (no WhatsUp Gold connection needed for device resolution).
    PushToWUG with Target requires RequireCompletePush.

.PARAMETER RequireCompletePush
    Validate every explicit target before exporting a plan. Strict WUG push is
    Requires all targets to scan successfully. Push actions require unique exact
    WUG network-address matches and verify monitor definitions and assignments.

.PARAMETER DryRun
    Show what would be created/assigned without making changes.

.PARAMETER WUGServer
    WhatsUp Gold server address. Default: resolved from vault.

.PARAMETER WUGCredential
    PSCredential for authenticating to WhatsUp Gold. When supplied, bypasses
    the vault-based WUG server resolution and connects directly.

.PARAMETER SkipDashboardDeployment
    Do not copy the generated dashboard to a local WUG installation.

.PARAMETER NonInteractive
    Suppress interactive prompts. Uses cached vault credentials.

.EXAMPLE
    .\Setup-WindowsDiskIO-Discovery.ps1

    Interactive mode -- resolves creds from vault (prompts on first run),
    scans all WUG devices, discovers disks, creates monitors.

.EXAMPLE
    .\Setup-WindowsDiskIO-Discovery.ps1 -Credential (Get-Credential)

    Interactive mode with explicit credential -- skips WMI vault lookup.

.EXAMPLE
    .\Setup-WindowsDiskIO-Discovery.ps1 -DeviceId @(100,101,102) -NonInteractive

    Scans specific devices non-interactively using vault credentials.

.EXAMPLE
    .\Setup-WindowsDiskIO-Discovery.ps1 -DeviceId 42 -Credential $cred -DryRun

    Shows what monitors would be created for device 42 without making changes.

.EXAMPLE
    .\Setup-WindowsDiskIO-Discovery.ps1 -DeviceId 42 -Credential $cred -IncludeCounter @('DiskReadsPersec','DiskWritesPersec')

    Only creates Disk Reads/sec and Disk Writes/sec monitors.

.EXAMPLE
    .\Setup-WindowsDiskIO-Discovery.ps1 -Target '10.0.0.5','10.0.0.6' -Action Dashboard

    Standalone mode -- scans hosts directly and generates an HTML dashboard.

.EXAMPLE
    .\Setup-WindowsDiskIO-Discovery.ps1 -Target '10.0.0.5' -Action ExportJSON -NonInteractive

    Scans a host and exports disk inventory to JSON. No WUG connection required.

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Requires: WhatsUpGoldPS module, PowerShell 5.1+
    Encoding: UTF-8 with BOM
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [int[]]$DeviceId,

    [PSCredential[]]$Credential,

    [string]$DeviceGroupSearch = 'Windows Infrastructure',

    [string]$DeviceGroupId,

    [bool]$WindowsOnly = $true,

    [string[]]$ExcludeInstance = @('_Total'),

    [ValidateSet('All', 'Physical', 'Logical')]
    [string]$DiskType = 'Logical',

    [ValidateSet('All', 'DiskReadsPersec', 'DiskWritesPersec', 'DiskTransfersPersec',
                 'DiskReadBytesPersec', 'DiskWriteBytesPersec', 'DiskBytesPersec',
                 'AvgDiskQueueLength', 'PercentDiskTime')]
    [string[]]$IncludeCounter,

    [ValidateRange(1, 1440)]
    [int]$PollingIntervalMinutes = 10,

    [int]$WmiTimeout = 10,

    [string]$NamePrefix = 'PhysDisk',

    [ValidateSet('PushToWUG', 'ExportJSON', 'ExportCSV', 'ShowTable', 'Dashboard', 'DashboardAndPush', 'None')]
    [string]$Action,

    [string[]]$Target,

    [string]$WUGServer,

    [PSCredential]$WUGCredential,

    [switch]$DryRun,

    [switch]$NonInteractive,

    [string]$OutputPath,

    [string]$PlanOutputPath,

    [switch]$SkipDashboardDeployment,

    [switch]$RequireCompletePush
)

if ($RequireCompletePush) {
    if (-not $Target -or $DeviceId) { throw 'RequireCompletePush requires explicit Target values and cannot be combined with DeviceId.' }
    if (-not $Action) { throw 'RequireCompletePush requires an explicit Action.' }
    if ($DiskType -eq 'All') { throw 'Strict WindowsDiskIO discovery requires a single DiskType.' }
    $seenTargets = @{}
    foreach ($t in $Target) {
        $ipAddress = $null
        if ([string]::IsNullOrWhiteSpace($t) -or $t -match '[@/\\?#\s]' -or
            ($t.Contains(':') -and -not [Net.IPAddress]::TryParse($t, [ref]$ipAddress)) -or
            $seenTargets.ContainsKey($t)) {
            throw 'Strict discovery requires distinct host names or IP addresses without credentials, paths or whitespace.'
        }
        $seenTargets[$t] = $true
    }
}

# --- Handle 'All' by running twice with each type ----------------------------
if ($DiskType -eq 'All') {
    if ($PlanOutputPath) { throw 'PlanOutputPath requires a single DiskType (Logical or Physical).' }
    $scriptPath = $MyInvocation.MyCommand.Path
    # Load helpers so we can resolve credentials once
    $scriptDir = Split-Path $scriptPath -Parent
    . (Join-Path $scriptDir 'DiscoveryHelpers.ps1')

    # Resolve credentials once here, then pass via -Credential to both passes
    if (-not $PSBoundParameters.ContainsKey('Credential') -or -not $Credential) {
        $credList = @()
        $credIndex = 1
        $wmiVaultName = "Windows.WMI.Credential.$credIndex"
        $credSplat = @{ Name = $wmiVaultName; CredType = 'PSCredential'; ProviderLabel = "Windows WMI #$credIndex" }
        if ($NonInteractive) { $credSplat.NonInteractive = $true }
        $firstCred = Resolve-DiscoveryCredential @credSplat
        if (-not $firstCred) {
            Write-Error "No WMI credentials available. Provide -Credential or configure the vault."
            return
        }
        $credList += $firstCred
        if (-not $NonInteractive) {
            while ($true) {
                Write-Host ""
                Write-Host "  Credential #$($credList.Count) loaded: $($credList[-1].UserName)" -ForegroundColor Gray
                Write-Host "  Add another credential to try if this one fails on some servers?" -ForegroundColor Cyan
                $addMore = Read-Host -Prompt "  [Y]es / [N]o (default: N)"
                if ($addMore -notmatch '^[Yy]') { break }
                $credIndex++
                $wmiVaultName = "Windows.WMI.Credential.$credIndex"
                $credSplat = @{ Name = $wmiVaultName; CredType = 'PSCredential'; ProviderLabel = "Windows WMI #$credIndex" }
                $nextCred = Resolve-DiscoveryCredential @credSplat
                if ($nextCred) { $credList += $nextCred } else { break }
            }
        }
        $Credential = $credList
    }

    # Build a splat of all bound params except DiskType
    $passThru = @{}
    foreach ($key in $PSBoundParameters.Keys) {
        if ($key -ne 'DiskType') { $passThru[$key] = $PSBoundParameters[$key] }
    }
    # Ensure resolved credentials are passed through
    $passThru['Credential'] = $Credential

    Write-Host ""
    Write-Host "DiskType=All: Running Logical pass first, then Physical." -ForegroundColor Cyan
    Write-Host ""
    & $scriptPath -DiskType Logical @passThru
    Write-Host ""
    & $scriptPath -DiskType Physical @passThru
    return
}

# --- Load discovery helpers (vault, credential resolver) ----------------------
$scriptDir = Split-Path $MyInvocation.MyCommand.Path -Parent
$discoveryHelpersPath = Join-Path $scriptDir 'DiscoveryHelpers.ps1'
if (Test-Path $discoveryHelpersPath) {
    . $discoveryHelpersPath
}
else {
    Write-Error "DiscoveryHelpers.ps1 not found at '$discoveryHelpersPath'. Cannot continue."
    return
}

# Load dynamic dashboard generator (fallback)
$dynDashPath = Join-Path (Split-Path $scriptDir -Parent) 'reports\Export-DynamicDashboardHtml.ps1'
if (Test-Path $dynDashPath) { . $dynDashPath }

# Load provider-specific Windows dashboard functions
$winProviderPath = Join-Path $scriptDir 'DiscoveryProvider-Windows.ps1'
if (Test-Path $winProviderPath) { . $winProviderPath }

# =============================================================================
# Configuration: Counter definitions
# =============================================================================
# Each entry maps a friendly key to the WMI property name and a human-readable
# display label used in the WUG monitor name.
$script:CounterDefinitions = [ordered]@{
    DiskReadsPersec       = @{ Property = 'DiskReadsPersec';       Label = 'Disk Reads/sec' }
    DiskWritesPersec      = @{ Property = 'DiskWritesPersec';      Label = 'Disk Writes/sec' }
    DiskTransfersPersec   = @{ Property = 'DiskTransfersPersec';   Label = 'Disk Transfers/sec (IOPS)' }
    DiskReadBytesPersec   = @{ Property = 'DiskReadBytesPersec';   Label = 'Disk Read Bytes/sec' }
    DiskWriteBytesPersec  = @{ Property = 'DiskWriteBytesPersec';  Label = 'Disk Write Bytes/sec' }
    DiskBytesPersec       = @{ Property = 'DiskBytesPersec';       Label = 'Disk Bytes/sec (Total)' }
    AvgDiskQueueLength    = @{ Property = 'AvgDiskQueueLength';    Label = 'Avg. Disk Queue Length' }
    PercentDiskTime       = @{ Property = 'PercentDiskTime';       Label = '% Disk Time' }
}

# Default counters (IOPS only) when -IncludeCounter is not specified
$script:DefaultCounters = @('DiskTransfersPersec')

# Resolve WMI class and name prefix based on DiskType
if ($DiskType -eq 'Logical') {
    $WmiClass = 'Win32_PerfFormattedData_PerfDisk_LogicalDisk'
    if (-not $PSBoundParameters.ContainsKey('NamePrefix')) { $NamePrefix = 'LogDisk' }
}
else {
    $WmiClass = 'Win32_PerfFormattedData_PerfDisk_PhysicalDisk'
    if (-not $PSBoundParameters.ContainsKey('NamePrefix')) { $NamePrefix = 'PhysDisk' }
}

# Filter to requested counters only
if ($IncludeCounter -and $IncludeCounter -contains 'All') {
    # All counters
    $activeCounters = $script:CounterDefinitions
}
elseif ($IncludeCounter) {
    $activeCounters = [ordered]@{}
    foreach ($key in $IncludeCounter) {
        if ($script:CounterDefinitions.Contains($key)) {
            $activeCounters[$key] = $script:CounterDefinitions[$key]
        }
    }
}
else {
    # Default: IOPS only
    $activeCounters = [ordered]@{}
    foreach ($key in $script:DefaultCounters) {
        $activeCounters[$key] = $script:CounterDefinitions[$key]
    }
}

if ($activeCounters.Count -eq 0) {
    Write-Error "No valid counters selected. Exiting."
    return
}

# =============================================================================
# Preflight: WUG connection (only needed when resolving devices from WUG or pushing)
# =============================================================================
$needsWUG = (-not $Target) -or ($Action -eq 'PushToWUG') -or ($Action -eq 'DashboardAndPush')
if ($needsWUG) {
if (-not $global:WUGBearerHeaders -or -not $global:WhatsUpServerBaseURI) {
    if ($WUGCredential) {
        # Direct credential supplied -- bypass vault resolution
        $wugUri = if ($WUGServer) { $WUGServer } else { 'https://localhost:9644' }
        try {
            Connect-WUGServer -serverUri $wugUri -Credential $WUGCredential -IgnoreSSLErrors
            Write-Host "Connected to WhatsUp Gold." -ForegroundColor Green
        }
        catch {
            Write-Error "Failed to connect to WhatsUp Gold: $_"
            return
        }
    }
    else {
    Write-Host "Not connected to WhatsUp Gold. Resolving from vault..." -ForegroundColor Yellow
    $wugSplat = @{ Name = 'WUG.Server'; CredType = 'WUGServer'; ProviderLabel = 'WhatsUp Gold' }
    if ($NonInteractive) { $wugSplat.NonInteractive = $true }
    $wugResolved = Resolve-DiscoveryCredential @wugSplat
    if (-not $wugResolved) {
        Write-Error "No WhatsUp Gold server credentials available. Run Connect-WUGServer or configure the vault."
        return
    }
    # Connect using resolved vault credentials
    $wugConnSplat = @{}
    if ($wugResolved -is [hashtable]) {
        $wugConnSplat.Server = $wugResolved.Server
        if ($wugResolved.Port)     { $wugConnSplat.Port = $wugResolved.Port }
        if ($wugResolved.Protocol) { $wugConnSplat.Protocol = $wugResolved.Protocol }
        if ($wugResolved.Credential) { $wugConnSplat.Credential = $wugResolved.Credential }
        if ($wugResolved.IgnoreSSL) { $wugConnSplat.IgnoreSSL = $true }
    }
    elseif ($WUGServer) {
        $wugConnSplat.Server = $WUGServer
    }
    try {
        Connect-WUGServer @wugConnSplat
        Write-Host "Connected to WhatsUp Gold." -ForegroundColor Green
    }
    catch {
        Write-Error "Failed to connect to WhatsUp Gold: $_"
        return
    }
    }
}
} # end needsWUG

# =============================================================================
# Resolve WMI credentials (vault-backed, multi-credential support)
# =============================================================================
# Build an ordered list of credentials to try per device.
$credentialList = [System.Collections.Generic.List[PSCredential]]::new()

if ($Credential) {
    # Explicit parameter -- use as-is
    foreach ($c in $Credential) { $credentialList.Add($c) }
}
else {
    # Resolve first credential from vault
    $credIndex = 1
    $wmiVaultName = "Windows.WMI.Credential.$credIndex"
    $credSplat = @{ Name = $wmiVaultName; CredType = 'PSCredential'; ProviderLabel = "Windows WMI #$credIndex" }
    if ($NonInteractive) { $credSplat.NonInteractive = $true }
    $firstCred = Resolve-DiscoveryCredential @credSplat
    if (-not $firstCred) {
        Write-Error "No WMI credentials available. Provide -Credential or configure the vault."
        return
    }
    $credentialList.Add($firstCred)

    # Offer to add more credentials (interactive only)
    if (-not $NonInteractive) {
        while ($true) {
            Write-Host ""
            Write-Host "  Credential #$($credentialList.Count) loaded: $($credentialList[-1].UserName)" -ForegroundColor Gray
            Write-Host "  Add another credential to try if this one fails on some servers?" -ForegroundColor Cyan
            $addMore = Read-Host -Prompt "  [Y]es / [N]o (default: N)"
            if ($addMore -notmatch '^[Yy]') { break }

            $credIndex++
            $wmiVaultName = "Windows.WMI.Credential.$credIndex"
            $credSplat = @{ Name = $wmiVaultName; CredType = 'PSCredential'; ProviderLabel = "Windows WMI #$credIndex" }
            $nextCred = Resolve-DiscoveryCredential @credSplat
            if ($nextCred) {
                $credentialList.Add($nextCred)
            }
            else {
                Write-Host "  Skipped." -ForegroundColor Yellow
                break
            }
        }
    }
    else {
        # Non-interactive: load any additional vault entries that already exist
        while ($true) {
            $credIndex++
            $wmiVaultName = "Windows.WMI.Credential.$credIndex"
            $credSplat = @{ Name = $wmiVaultName; CredType = 'PSCredential'; NonInteractive = $true }
            $nextCred = Resolve-DiscoveryCredential @credSplat
            if ($nextCred) {
                $credentialList.Add($nextCred)
            }
            else {
                break
            }
        }
    }
}

Write-Host ""
Write-Host "  Credentials to try ($($credentialList.Count)):" -ForegroundColor Cyan
for ($ci = 0; $ci -lt $credentialList.Count; $ci++) {
    Write-Host "    [$($ci + 1)] $($credentialList[$ci].UserName)" -ForegroundColor Gray
}

# =============================================================================
# STEP 1: Resolve target devices (smart Windows group detection)
# =============================================================================
Write-Host ""
Write-Host "=== Windows Physical Disk IO Discovery ===" -ForegroundColor Cyan
Write-Host ""

$standaloneMode = $false
if ($Target -and $RequireCompletePush -and $Action -in @('PushToWUG', 'DashboardAndPush')) {
    $devices = @()
    $seenDeviceIds = @{}
    foreach ($t in $Target) {
        $matches = @(Get-WUGDevice -SearchValue $t -ErrorAction Stop | Where-Object {
            $_.networkAddress -and $_.networkAddress -ieq $t
        })
        if ($matches.Count -ne 1) {
            throw "Target '$t' must match exactly one WUG device by network address; found $($matches.Count). No WUG changes made."
        }
        $deviceIdValue = 0
        if (-not [int]::TryParse([string]$matches[0].id, [ref]$deviceIdValue) -or $deviceIdValue -le 0 -or
            $seenDeviceIds.ContainsKey("$deviceIdValue")) {
            throw "Target '$t' has an invalid or duplicate WUG device ID. No WUG changes made."
        }
        $seenDeviceIds["$deviceIdValue"] = $true
        $devices += [pscustomobject]@{
            id = $deviceIdValue
            displayName = $matches[0].displayName
            hostName = $matches[0].hostName
            networkAddress = $t
        }
    }
}
elseif ($Target) {
    # Standalone mode: scan specified hosts directly (no WUG device lookup)
    $standaloneMode = $true
    Write-Host "Standalone mode: scanning $($Target.Count) specified host(s)..." -ForegroundColor Cyan
    $devices = @()
    $targetId = 0
    foreach ($t in $Target) {
        $targetId++
        $devices += [PSCustomObject]@{
            id             = "target-$targetId"
            displayName    = $t
            hostName       = $t
            networkAddress = $t
            role           = 'Windows'
        }
    }
}
elseif ($DeviceId) {
    Write-Host "Fetching $($DeviceId.Count) specified device(s) from WhatsUp Gold..." -ForegroundColor Cyan
    $devices = @()
    foreach ($dId in $DeviceId) {
        try {
            $dev = Get-WUGDevice -DeviceId $dId
            if ($dev) { $devices += $dev }
        }
        catch {
            Write-Warning "Could not retrieve device ID ${dId}: $_"
        }
    }
}
else {
    # --- Auto-resolve device group ------------------------------------------
    $resolvedGroupId = $null

    if ($DeviceGroupId) {
        # Explicit group ID provided
        $resolvedGroupId = $DeviceGroupId
        Write-Host "Using explicit device group ID: $resolvedGroupId" -ForegroundColor Cyan
    }
    elseif ($DeviceGroupSearch) {
        Write-Host "Searching for device group matching '$DeviceGroupSearch'..." -ForegroundColor Cyan
        try {
            $matchingGroups = @(Get-WUGDeviceGroup -SearchValue $DeviceGroupSearch)
            if ($matchingGroups.Count -eq 1) {
                $resolvedGroupId = $matchingGroups[0].id
                Write-Host "  Found group: '$($matchingGroups[0].name)' (ID: $resolvedGroupId)" -ForegroundColor Green
            }
            elseif ($matchingGroups.Count -gt 1) {
                Write-Host "  Found $($matchingGroups.Count) matching groups:" -ForegroundColor Cyan
                for ($gi = 0; $gi -lt $matchingGroups.Count; $gi++) {
                    $g = $matchingGroups[$gi]
                    $devCount = if ($g.deviceCount) { $g.deviceCount } else { '?' }
                    Write-Host "    [$($gi + 1)] $($g.name) (ID: $($g.id), Devices: $devCount)" -ForegroundColor White
                }
                if (-not $NonInteractive) {
                    Write-Host ""
                    $groupChoice = Read-Host -Prompt "  Select group number [default: 1]"
                    if (-not $groupChoice) { $groupChoice = '1' }
                    $groupIdx = [int]$groupChoice - 1
                    if ($groupIdx -ge 0 -and $groupIdx -lt $matchingGroups.Count) {
                        $resolvedGroupId = $matchingGroups[$groupIdx].id
                        Write-Host "  Selected: '$($matchingGroups[$groupIdx].name)' (ID: $resolvedGroupId)" -ForegroundColor Green
                    }
                    else {
                        Write-Warning "Invalid selection. Using first match."
                        $resolvedGroupId = $matchingGroups[0].id
                    }
                }
                else {
                    # Non-interactive: pick the first match
                    $resolvedGroupId = $matchingGroups[0].id
                    Write-Host "  Auto-selected: '$($matchingGroups[0].name)' (ID: $resolvedGroupId)" -ForegroundColor Gray
                }
            }
            else {
                Write-Host "  No groups matching '$DeviceGroupSearch'. Falling back to all devices." -ForegroundColor Yellow
            }
        }
        catch {
            Write-Warning "Failed to search device groups: $_. Falling back to all devices."
        }
    }

    if (-not $resolvedGroupId) { $resolvedGroupId = '-1' }
    Write-Host "Fetching devices from group $resolvedGroupId..." -ForegroundColor Cyan
    $devices = @(Get-WUGDevice -DeviceGroupID $resolvedGroupId)

    # --- Filter to Windows-only by role --------------------------------------
    if ($WindowsOnly -and $devices.Count -gt 0) {
        $preCount = $devices.Count
        $devices = @($devices | Where-Object {
            ($_.role -and $_.role -match 'Windows') -or
            ($_.description -and $_.description -match 'Windows')
        })
        $filtered = $preCount - $devices.Count
        if ($filtered -gt 0) {
            Write-Host "  Filtered to Windows devices: $($devices.Count) of $preCount (skipped $filtered non-Windows)." -ForegroundColor Gray
        }
    }
}

if (-not $devices -or $devices.Count -eq 0) {
    Write-Error "No devices found. Exiting."
    return
}

Write-Host "Found $($devices.Count) device(s)." -ForegroundColor Green
Write-Host ""

# =============================================================================
# STEP 2: Scan each device via WMI to discover disk instances
# =============================================================================
# Structure: $deviceDisks[deviceId] = @( "0 C:", "1 D:", ... )
$deviceDisks = @{}
$allInstances = @{}   # unique instance -> $true (dedup across all devices)
$deviceInfo = @{}     # deviceId -> @{ Name; IP }
$deviceDiskStats = @{} # deviceId -> @{ "instanceName" -> @{ CounterKey = value; ... } }
$successfulTargets = 0

$scanIndex = 0
foreach ($dev in $devices) {
    $scanIndex++
    $devId   = $dev.id
    $devName = if ($dev.displayName) { $dev.displayName } else { $dev.hostName }
    $devIP   = $dev.networkAddress

    if (-not $devIP) {
        Write-Warning "Device '$devName' (ID: $devId) has no network address. Skipping."
        continue
    }

    $deviceInfo[$devId] = @{ Name = $devName; IP = $devIP }

    $pct = [Math]::Round(($scanIndex / $devices.Count) * 100)
    Write-Progress -Activity "Scanning devices via WMI" `
        -Status "$devName ($devIP) [$scanIndex of $($devices.Count)]" `
        -PercentComplete $pct

    Write-Host "  [$scanIndex/$($devices.Count)] Scanning $devName ($devIP)..." -ForegroundColor Gray -NoNewline

    # Try each credential in order; stop on first success or non-auth failure
    $scanSuccess = $false
    for ($ci = 0; $ci -lt $credentialList.Count; $ci++) {
        $tryCred = $credentialList[$ci]
        if ($credentialList.Count -gt 1 -and $ci -gt 0) {
            Write-Host "" -NoNewline  # newline before retry
            Write-Host "    Retrying with credential #$($ci + 1) ($($tryCred.UserName))..." -ForegroundColor DarkGray -NoNewline
        }

        try {
            # WMI does not allow explicit credentials for local connections
            $isLocal = ($devIP -eq 'localhost' -or $devIP -eq '127.0.0.1' -or $devIP -eq '::1' -or $devIP -eq $env:COMPUTERNAME -or $devIP -eq '.')
            $wmiSplat = @{ Class = $WmiClass; ErrorAction = 'Stop' }
            if (-not $isLocal) { $wmiSplat.ComputerName = $devIP; $wmiSplat.Credential = $tryCred }
            if ($RequireCompletePush) {
                $probeSplat = $wmiSplat.Clone()
                $probeSplat.Class = 'Win32_OperatingSystem'
                if (-not (Get-WmiObject @probeSplat)) { throw 'The target did not return an operating system inventory.' }
            }
            $perfData = Get-WmiObject @wmiSplat |
                Where-Object { $_.Name -and $_.Name -ne '' }

            # Success -- process results
            if (-not $perfData) {
                Write-Host " no disks found." -ForegroundColor Yellow
                $scanSuccess = $true
                $successfulTargets++
                break
            }

            $instances = @()
            foreach ($disk in $perfData) {
                $instanceName = $disk.Name

                # Apply exclusion filter
                $excluded = $false
                foreach ($pattern in $ExcludeInstance) {
                    if ($instanceName -like "*$pattern*") {
                        $excluded = $true
                        break
                    }
                }
                if ($excluded) { continue }

                $instances += $instanceName
                $allInstances[$instanceName] = $true

                # Capture current counter values for dashboard/export
                if (-not $deviceDiskStats.ContainsKey($devId)) {
                    $deviceDiskStats[$devId] = @{}
                }
                $snap = [ordered]@{}
                foreach ($ck in $activeCounters.Keys) {
                    $prop = $activeCounters[$ck].Property
                    $val  = $disk.$prop
                    if ($null -ne $val) {
                        $snap[$ck] = [double]$val
                    }
                }
                $deviceDiskStats[$devId][$instanceName] = $snap
            }

            if ($instances.Count -gt 0) {
                $deviceDisks[$devId] = $instances
                $credLabel = if ($credentialList.Count -gt 1) { " [cred #$($ci + 1)]" } else { '' }
                Write-Host " found $($instances.Count) disk(s): $($instances -join ', ')$credLabel" -ForegroundColor Green
            }
            else {
                Write-Host " no disks after filtering." -ForegroundColor Yellow
            }
            $scanSuccess = $true
            $successfulTargets++
            break  # done with this device
        }
        catch [System.UnauthorizedAccessException] {
            # Auth failure -- try next credential if available
            if ($ci -lt ($credentialList.Count - 1)) {
                Write-Verbose "Credential #$($ci + 1) ($($tryCred.UserName)) access denied on ${devIP}. Trying next."
                continue
            }
            Write-Host " access denied (all $($credentialList.Count) credential(s) failed)." -ForegroundColor Red
            Write-Verbose "UnauthorizedAccessException on ${devIP}: $_"
        }
        catch [System.Runtime.InteropServices.COMException] {
            $comMsg = $_.Exception.Message
            # Access-denied COM errors (0x80070005) -- try next credential
            if ($comMsg -match 'Access is denied|0x80070005') {
                if ($ci -lt ($credentialList.Count - 1)) {
                    Write-Verbose "Credential #$($ci + 1) ($($tryCred.UserName)) COM access denied on ${devIP}. Trying next."
                    continue
                }
                Write-Host " access denied (all $($credentialList.Count) credential(s) failed)." -ForegroundColor Red
            }
            else {
                # RPC unavailable, network error, etc. -- no point trying another cred
                Write-Host " WMI/RPC unavailable." -ForegroundColor Red
            }
            Write-Verbose "COMException on ${devIP}: $_"
        }
        catch {
            # Non-auth error -- don't try more creds, skip device
            Write-Host " failed: $($_.Exception.Message)" -ForegroundColor Red
            Write-Verbose "Error on ${devIP}: $_"
            break
        }
    }
}

Write-Progress -Activity "Scanning devices via WMI" -Completed

if ($RequireCompletePush -and $successfulTargets -ne $Target.Count) {
    throw "Strict WindowsDiskIO discovery failed for $($Target.Count - $successfulTargets) target(s); no WUG changes or plan export were made."
}

if ($deviceDisks.Count -eq 0 -and -not $RequireCompletePush) {
    Write-Warning "No physical disks discovered on any device. Nothing to do."
    return
}

if ($PlanOutputPath) {
    $runnerPlan = @(foreach ($devId in $deviceDisks.Keys) {
        $info = $deviceInfo[$devId]
        foreach ($instance in $deviceDisks[$devId]) {
            foreach ($counterKey in $activeCounters.Keys) {
                $def = $activeCounters[$counterKey]
                $name = "${NamePrefix} - ${instance} - $($def.Label)"
                [pscustomobject]@{
                    DeviceName = $info.Name; DeviceIP = $info.IP; ProviderName = 'WindowsDiskIO'
                    Name = $name; ItemType = 'PerformanceMonitor'; MonitorType = 'WmiFormatted'
                    UniqueKey = "WindowsDiskIO:$($info.IP):${DiskType}:${instance}:${counterKey}"
                    MonitorParams = @{
                        Name = $name; WmiFormattedRelativePath = $WmiClass
                        WmiFormattedPropertyName = $def.Property
                        WmiFormattedDisplayname = "$($def.Label) ($instance)"
                        WmiFormattedInstanceName = $instance; WmiFormattedTimeout = $WmiTimeout
                    }
                    Tags = @('Windows', 'DiskIO')
                }
            }
        }
    })
    Export-DiscoveryRunnerPlan -Plan $runnerPlan -Path $PlanOutputPath
}

if ($deviceDisks.Count -eq 0) {
    Write-Warning "No disks discovered on any device. Nothing to do."
    return
}

$sortedInstances = @($allInstances.Keys | Sort-Object)

Write-Host ""
Write-Host "--- Discovery Summary ---" -ForegroundColor Cyan
Write-Host "  Devices scanned:       $($devices.Count)" -ForegroundColor White
Write-Host "  Devices with disks:    $($deviceDisks.Count)" -ForegroundColor White
Write-Host "  Unique disk instances: $($sortedInstances.Count)" -ForegroundColor White
Write-Host "  Counters per disk:     $($activeCounters.Count)" -ForegroundColor White
Write-Host "  Unique instances:      $($sortedInstances -join ', ')" -ForegroundColor Gray
Write-Host ""

# Show per-device breakdown
Write-Host "  Per-device disk map:" -ForegroundColor White
foreach ($devId in ($deviceDisks.Keys | Sort-Object)) {
    $info = $deviceInfo[$devId]
    $disks = $deviceDisks[$devId] -join ', '
    Write-Host "    $($info.Name) ($($info.IP)): $disks" -ForegroundColor Gray
}
Write-Host ""

$totalMonitors   = $sortedInstances.Count * $activeCounters.Count
$totalAssignments = 0
foreach ($devId in $deviceDisks.Keys) {
    $totalAssignments += $deviceDisks[$devId].Count * $activeCounters.Count
}

Write-Host "  Monitors to create (library):  up to $totalMonitors" -ForegroundColor White
Write-Host "  Assignments to make (devices): up to $totalAssignments" -ForegroundColor White
Write-Host ""

if ($DryRun) {
    Write-Host "[DRY RUN] Listing planned monitors:" -ForegroundColor Yellow
    Write-Host ""
    foreach ($instance in $sortedInstances) {
        foreach ($counterKey in $activeCounters.Keys) {
            $def = $activeCounters[$counterKey]
            $monName = "${NamePrefix} - ${instance} - $($def.Label)"
            $assignTo = @()
            foreach ($devId in $deviceDisks.Keys) {
                if ($deviceDisks[$devId] -contains $instance) {
                    $assignTo += "$($deviceInfo[$devId].Name)(#$devId)"
                }
            }
            Write-Host "  [CREATE] $monName" -ForegroundColor Gray
            Write-Host "           Assign to: $($assignTo -join ', ')" -ForegroundColor DarkGray
        }
    }
    Write-Host ""
    Write-Host "[DRY RUN] No changes made." -ForegroundColor Yellow
    return
}

# =============================================================================
# STEP 3: Action routing (menu or -Action parameter)
# =============================================================================
if ($OutputPath) {
    $OutputDir = $OutputPath
} else {
    $OutputDir = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output'
}
if (-not (Test-Path $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }

$choice = $null
if ($Action) {
    switch ($Action) {
        'PushToWUG'        { $choice = '1' }
        'ExportJSON'       { $choice = '2' }
        'ExportCSV'        { $choice = '3' }
        'ShowTable'        { $choice = '4' }
        'Dashboard'        { $choice = '5' }
        'None'             { $choice = '6' }
        'DashboardAndPush' { $choice = '7' }
    }
}

if (-not $choice -and $NonInteractive) { $choice = '5' }

if (-not $choice) {
    Write-Host "What would you like to do with the discovered disks?" -ForegroundColor Cyan
    if ($standaloneMode) {
        Write-Host "  [1] Push monitors to WhatsUp Gold (not available in standalone mode)" -ForegroundColor DarkGray
    }
    else {
        Write-Host "  [1] Push monitors to WhatsUp Gold (creates library monitors + assigns)"
    }
    Write-Host "  [2] Export to JSON file"
    Write-Host "  [3] Export to CSV file"
    Write-Host "  [4] Show full table in console"
    Write-Host "  [5] Generate HTML dashboard (disk inventory)"
    Write-Host "  [6] Exit (do nothing)"
    if (-not $standaloneMode) {
        Write-Host "  [7] Dashboard + Push to WUG"
    }
    Write-Host ""
    $choice = Read-Host -Prompt "Choice [1-7]"
}

# Handle DashboardAndPush: run Dashboard then PushToWUG sequentially
if ($choice -eq '7') {
    $actionsToRun = @('5', '1')
} else {
    $actionsToRun = @($choice)
}

# Build export-friendly data for JSON/CSV/Table/Dashboard
$exportData = @()
foreach ($devId in ($deviceDisks.Keys | Sort-Object)) {
    $info  = $deviceInfo[$devId]
    foreach ($instance in $deviceDisks[$devId]) {
        $row = [ordered]@{
            DeviceId = $devId
            Host     = $info.Name
            IP       = $info.IP
            DiskType = $DiskType
            Instance = $instance
        }
        # Add actual counter values from the WMI snapshot
        $snap = $null
        if ($deviceDiskStats.ContainsKey($devId) -and $deviceDiskStats[$devId].ContainsKey($instance)) {
            $snap = $deviceDiskStats[$devId][$instance]
        }
        foreach ($ck in $activeCounters.Keys) {
            $label = $activeCounters[$ck].Label
            if ($snap -and $snap.Contains($ck)) {
                $row[$label] = $snap[$ck]
            }
            else {
                $row[$label] = $null
            }
        }
        $exportData += [PSCustomObject]$row
    }
}

foreach ($currentChoice in $actionsToRun) {
switch ($currentChoice) {
    '1' {
        # PushToWUG
        if ($standaloneMode) {
            Write-Warning "Push to WUG requires devices resolved from WhatsUp Gold. Omit -Target or use -DeviceId."
            continue
        }

        if ($RequireCompletePush) {
            # Validate every existing definition and assignment before creating anything.
            $strictDefinitions = @{}
            $strictIds = @{}
            $strictIdNames = @{}
            $strictAssignments = @{}
            foreach ($dev in $devices) {
                $credentials = @(Get-WUGDeviceCredential -DeviceId $dev.id -Type windows -ErrorAction Stop)
                if (-not @($credentials | Where-Object { $_.type -ieq 'windows' -and $_.id }).Count) {
                    throw "Device $($dev.id) has no Windows credential assigned; no WUG changes made."
                }
                $strictAssignments["$($dev.id)"] = @(Get-WUGPerformanceMonitor -DeviceId $dev.id -View status -ErrorAction Stop)
            }
            foreach ($instance in $sortedInstances) {
                foreach ($counterKey in $activeCounters.Keys) {
                    $def = $activeCounters[$counterKey]
                    $name = "${NamePrefix} - ${instance} - $($def.Label)"
                    if ($strictDefinitions.ContainsKey($name)) { throw "Duplicate monitor name '$name'." }
                    $strictDefinitions[$name] = @{
                        Instance = $instance
                        Property = $def.Property
                        Display = "$($def.Label) ($instance)"
                    }
                }
            }
            function Test-StrictDiskMonitor($monitor, $definition) {
                if ($monitor.ClassId -ine 'fa070b5c-9a2b-4f60-ade7-c2200e102033') { return $false }
                $expected = @{
                    'WMI:Counter-RelativePath' = $WmiClass
                    'WMI:Counter-PropertyName' = $definition.Property
                    'WMI:Counter-Displayname' = $definition.Display
                    'WMI:Counter-InstanceName' = $definition.Instance
                    'WMI:Counter-Timeout' = [string]$WmiTimeout
                    'Device:Address' = ''
                }
                foreach ($key in $expected.Keys) {
                    $bags = @($monitor.PropertyBags | Where-Object { $_.name -ieq $key })
                    if ($bags.Count -ne 1 -or [string]$bags[0].value -cne [string]$expected[$key]) { return $false }
                }
                return $true
            }
            foreach ($name in $strictDefinitions.Keys) {
                $found = @(Get-WUGPerformanceMonitor -Search $name -View details -ErrorAction Stop |
                    Where-Object { $_.Name -ieq $name })
                if ($found.Count -gt 1) { throw "Ambiguous monitor '$name'; no WUG changes made." }
                if ($found.Count -eq 1) {
                    if (-not (Test-StrictDiskMonitor $found[0] $strictDefinitions[$name])) {
                        throw "Monitor '$name' has conflicting configuration; no WUG changes made."
                    }
                    $id = if ($found[0].MonitorId) { $found[0].MonitorId } else { $found[0].Id }
                    $numericId = 0
                    if (-not [int]::TryParse([string]$id, [ref]$numericId) -or $numericId -le 0) {
                        throw "Monitor '$name' has an invalid library ID."
                    }
                    if ($strictIdNames.ContainsKey("$numericId")) { throw "Duplicate library ID $numericId." }
                    $strictIdNames["$numericId"] = $name
                    $strictIds[$name] = $numericId
                }
            }
            foreach ($name in $strictIds.Keys) {
                $id = $strictIds[$name]
                foreach ($devId in $deviceDisks.Keys) {
                    if ($deviceDisks[$devId] -notcontains $strictDefinitions[$name].Instance) { continue }
                    $assigned = @($strictAssignments["$devId"] | Where-Object { [string]$_.MonitorTypeId -eq [string]$id })
                    if ($assigned.Count -gt 1 -or ($assigned.Count -eq 1 -and
                        (-not $assigned[0].Enabled -or [int]$assigned[0].PollingIntervalMin -ne $PollingIntervalMinutes))) {
                        throw "Monitor '$name' has conflicting assignments on device $devId; no WUG changes made."
                    }
                }
            }
            foreach ($name in $strictDefinitions.Keys) {
                if ($strictIds.ContainsKey($name)) { continue }
                if (-not $PSCmdlet.ShouldProcess($name, 'Create performance monitor')) { continue }
                $definition = $strictDefinitions[$name]
                Add-WUGPerformanceMonitor -Type WmiFormatted -Name $name `
                    -WmiFormattedRelativePath $WmiClass -WmiFormattedPropertyName $definition.Property `
                    -WmiFormattedDisplayname $definition.Display -WmiFormattedInstanceName $definition.Instance `
                    -WmiFormattedTimeout $WmiTimeout -Confirm:$false -ErrorAction Stop | Out-Null
                $found = @(Get-WUGPerformanceMonitor -Search $name -View details -ErrorAction Stop |
                    Where-Object { $_.Name -ieq $name })
                if ($found.Count -ne 1 -or -not (Test-StrictDiskMonitor $found[0] $definition)) {
                    throw "Created monitor '$name' did not verify."
                }
                $id = if ($found[0].MonitorId) { $found[0].MonitorId } else { $found[0].Id }
                $numericId = 0
                if (-not [int]::TryParse([string]$id, [ref]$numericId) -or $numericId -le 0) {
                    throw "Created monitor '$name' has an invalid library ID."
                }
                if ($strictIdNames.ContainsKey("$numericId")) { throw "Duplicate library ID $numericId." }
                $strictIdNames["$numericId"] = $name
                $strictIds[$name] = $numericId
            }
            foreach ($name in $strictDefinitions.Keys) {
                if (-not $strictIds.ContainsKey($name)) { continue }
                $id = $strictIds[$name]
                foreach ($devId in $deviceDisks.Keys) {
                    if ($deviceDisks[$devId] -notcontains $strictDefinitions[$name].Instance) { continue }
                    $assigned = @($strictAssignments["$devId"] | Where-Object { [string]$_.MonitorTypeId -eq [string]$id })
                    if ($assigned.Count -eq 0) {
                        if (-not $PSCmdlet.ShouldProcess("Device $devId", "Assign monitor '$name'")) { continue }
                        Add-WUGPerformanceMonitorToDevice -DeviceId $devId -MonitorId $id `
                            -PollingIntervalMinutes $PollingIntervalMinutes -Enabled true -Confirm:$false -ErrorAction Stop | Out-Null
                    }
                    $verified = @(Get-WUGPerformanceMonitor -DeviceId $devId -MonitorTypeId $id -View status -ErrorAction Stop |
                        Where-Object { [string]$_.MonitorTypeId -eq [string]$id })
                    if ($verified.Count -ne 1 -or -not $verified[0].Enabled -or
                        [int]$verified[0].PollingIntervalMin -ne $PollingIntervalMinutes) {
                        throw "Monitor '$name' assignment on device $devId did not verify."
                    }
                }
            }
            Write-Host "Strict disk monitor push verified." -ForegroundColor Green
            continue
        }

        # --- Fetch existing WUG performance monitors to avoid duplicates ------
        Write-Host "Checking existing performance monitors in WUG library..." -ForegroundColor Cyan

        $existingMonitors = @(Get-WUGPerformanceMonitor -Search $NamePrefix -View 'info')
        $existingLookup = @{}
        foreach ($mon in $existingMonitors) {
            $existingLookup[$mon.Name] = $mon
        }

        Write-Host "  Found $($existingMonitors.Count) existing monitor(s) matching prefix '$NamePrefix'." -ForegroundColor Gray

        # Pre-fetch existing monitor assignments per device
        Write-Host "Checking existing device monitor assignments..." -ForegroundColor Cyan
        $deviceExistingMonitors = @{}
        foreach ($devId in $deviceDisks.Keys) {
            $deviceExistingMonitors[$devId] = @{}
            try {
                $assigned = @(Get-WUGPerformanceMonitor -DeviceId $devId -Search $NamePrefix -View 'basic')
                foreach ($a in $assigned) {
                    $typeId = if ($a.MonitorTypeId) { $a.MonitorTypeId } elseif ($a.monitorTypeId) { $a.monitorTypeId } else { $null }
                    if ($typeId) {
                        $deviceExistingMonitors[$devId]["$typeId"] = $true
                    }
                }
                Write-Verbose "  Device $devId ($($deviceInfo[$devId].Name)): $($assigned.Count) existing '$NamePrefix' monitors."
            }
            catch {
                Write-Verbose "  Could not check existing monitors for device ${devId}: $_"
            }
        }
        Write-Host "  Done." -ForegroundColor Gray
        Write-Host ""

        # --- Create library monitors and assign to devices --------------------
        $createdCount        = 0
        $skippedCount        = 0
        $assignedCount       = 0
        $alreadyAssignedCount = 0
        $failedCount         = 0

        $monitorIdCache = @{}
        foreach ($mon in $existingMonitors) {
            $monitorIdCache[$mon.Name] = if ($mon.MonitorId) { $mon.MonitorId } else { $mon.Id }
        }

        $totalSteps = $sortedInstances.Count * $activeCounters.Count
        $stepIndex  = 0

        foreach ($instance in $sortedInstances) {
            foreach ($counterKey in $activeCounters.Keys) {
                $stepIndex++
                $def     = $activeCounters[$counterKey]
                $monName = "${NamePrefix} - ${instance} - $($def.Label)"

                $pct = [Math]::Round(($stepIndex / $totalSteps) * 100)
                Write-Progress -Activity "Creating disk IO monitors" `
                    -Status "$monName [$stepIndex of $totalSteps]" `
                    -PercentComplete $pct

                if ($monitorIdCache.ContainsKey($monName)) {
                    $libId = $monitorIdCache[$monName]
                    Write-Verbose "Monitor '$monName' already exists (ID: $libId). Skipping creation."
                    $skippedCount++
                }
                else {
                    Write-Host "  Creating: $monName" -ForegroundColor White
                    try {
                        $result = Add-WUGPerformanceMonitor `
                            -Type WmiFormatted `
                            -Name $monName `
                            -WmiFormattedRelativePath $WmiClass `
                            -WmiFormattedPropertyName $def.Property `
                            -WmiFormattedDisplayname "$($def.Label) ($instance)" `
                            -WmiFormattedInstanceName $instance `
                            -WmiFormattedTimeout $WmiTimeout

                        if ($result -and $result.data -and $result.data.idMap) {
                            $libId = $result.data.idMap.resultId
                        }
                        elseif ($result -match 'library ID:\s*(\d+)') {
                            $libId = $Matches[1]
                        }
                        else {
                            $refetch = @(Get-WUGPerformanceMonitor -Search $monName -View 'info')
                            $match = $refetch | Where-Object { $_.Name -eq $monName } | Select-Object -First 1
                            if ($match) {
                                $libId = if ($match.MonitorId) { $match.MonitorId } else { $match.Id }
                            }
                            else {
                                Write-Warning "    Could not determine library ID for '$monName'. Skipping assignments."
                                $failedCount++
                                continue
                            }
                        }

                        $monitorIdCache[$monName] = $libId
                        $createdCount++
                        Write-Host "    Created (ID: $libId)" -ForegroundColor Green
                    }
                    catch {
                        Write-Error "    Failed to create '$monName': $_"
                        $failedCount++
                        continue
                    }
                }

                $libId = $monitorIdCache[$monName]
                foreach ($devId in $deviceDisks.Keys) {
                    if ($deviceDisks[$devId] -contains $instance) {
                        $info = $deviceInfo[$devId]

                        if ($deviceExistingMonitors.ContainsKey($devId) -and $deviceExistingMonitors[$devId].ContainsKey("$libId")) {
                            Write-Verbose "  '$monName' already assigned to $($info.Name) (ID: $devId). Skipping."
                            $alreadyAssignedCount++
                            continue
                        }

                        Write-Verbose "  Assigning '$monName' to $($info.Name) (ID: $devId)"
                        try {
                            Add-WUGPerformanceMonitorToDevice `
                                -DeviceId $devId `
                                -MonitorId $libId `
                                -PollingIntervalMinutes $PollingIntervalMinutes `
                                -Enabled "true"
                            $assignedCount++
                            if ($deviceExistingMonitors.ContainsKey($devId)) {
                                $deviceExistingMonitors[$devId]["$libId"] = $true
                            }
                        }
                        catch {
                            $errMsg = $_.Exception.Message
                            if ($errMsg -match '409|already assigned|already exists|duplicate') {
                                Write-Host "    Already assigned: $monName -> $($info.Name)" -ForegroundColor DarkGray
                                $alreadyAssignedCount++
                            }
                            else {
                                Write-Warning "    Failed to assign '$monName' to $($info.Name) (ID: ${devId}): $errMsg"
                                $failedCount++
                            }
                        }
                    }
                }
            }
        }

        Write-Progress -Activity "Creating disk IO monitors" -Completed

        Write-Host ""
        Write-Host "=== Disk IO Push Complete ===" -ForegroundColor Cyan
        Write-Host "  Monitors created:      $createdCount" -ForegroundColor Green
        Write-Host "  Monitors reused:       $skippedCount" -ForegroundColor Gray
        Write-Host "  Assignments made:      $assignedCount" -ForegroundColor Green
        Write-Host "  Already assigned:      $alreadyAssignedCount" -ForegroundColor Gray
        Write-Host "  Failures:              $failedCount" -ForegroundColor $(if ($failedCount -gt 0) { 'Red' } else { 'Gray' })
        Write-Host ""
    }
    '2' {
        # ExportJSON
        $jsonPath = Join-Path $OutputDir "WindowsDiskIO-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"
        $exportData | ConvertTo-Json -Depth 5 | Set-Content -Path $jsonPath -Encoding UTF8
        Write-Host "Exported to: $jsonPath" -ForegroundColor Green
    }
    '3' {
        # ExportCSV
        $csvPath = Join-Path $OutputDir "WindowsDiskIO-$(Get-Date -Format 'yyyyMMdd-HHmmss').csv"
        $exportData | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8
        Write-Host "Exported to: $csvPath" -ForegroundColor Green
    }
    '4' {
        # ShowTable
        $exportData | Format-Table -AutoSize
    }
    '5' {
        # Dashboard - generate HTML disk inventory report
        $dashPath = Join-Path $OutputDir 'WindowsDiskIO-Dashboard.html'

        if (Get-Command -Name 'Export-WindowsDiskIODashboardHtml' -ErrorAction SilentlyContinue) {
            Export-WindowsDiskIODashboardHtml -DashboardData $exportData `
                -OutputPath $dashPath `
                -ReportTitle 'Windows Disk IO Inventory'
        }
        elseif (Get-Command -Name 'Export-DynamicDashboardHtml' -ErrorAction SilentlyContinue) {
            # Build threshold rules for counter columns that have meaningful thresholds
            $thresholds = @()
            if ($activeCounters.ContainsKey('PercentDiskTime')) {
                $thresholds += @{ Field = '% Disk Time'; Warning = 70; Critical = 90 }
            }
            if ($activeCounters.ContainsKey('AvgDiskQueueLength')) {
                $thresholds += @{ Field = 'Avg. Disk Queue Length'; Warning = 2; Critical = 5 }
            }

            $dashSplat = @{
                Data         = $exportData
                OutputPath   = $dashPath
                ReportTitle  = 'Windows Disk IO Inventory'
                CardField    = @('Host', 'DiskType')
                ExportPrefix = 'WindowsDiskIO'
            }
            if ($thresholds.Count -gt 0) { $dashSplat.ThresholdField = $thresholds }

            Export-DynamicDashboardHtml @dashSplat
        }
        else {
            Write-Warning "No dashboard function available. Exporting as JSON instead."
            $jsonPath = Join-Path $OutputDir "WindowsDiskIO-$(Get-Date -Format 'yyyyMMdd-HHmmss').json"
            $exportData | ConvertTo-Json -Depth 5 | Set-Content -Path $jsonPath -Encoding UTF8
            Write-Host "JSON exported: $jsonPath" -ForegroundColor Green
            break
        }

        Write-Host "Dashboard generated: $dashPath" -ForegroundColor Green
        Write-Host "  Devices: $($deviceDisks.Count) | Instances: $($sortedInstances.Count) | Counters: $($activeCounters.Count)" -ForegroundColor Gray

        # Try to copy to WUG NmConsole
        $nmConsolePaths = @(
            "${env:ProgramFiles(x86)}\Ipswitch\WhatsUp\Html\NmConsole"
            "${env:ProgramFiles}\Ipswitch\WhatsUp\Html\NmConsole"
        )
        $nmConsolePath = if (-not $SkipDashboardDeployment) { $nmConsolePaths | Where-Object { Test-Path $_ } | Select-Object -First 1 }
        if ($nmConsolePath) {
            $wugDashDir = Join-Path $nmConsolePath 'dashboards'
            if (-not (Test-Path $wugDashDir)) { New-Item -ItemType Directory -Path $wugDashDir -Force | Out-Null }
            $wugDashPath = Join-Path $wugDashDir 'WindowsDiskIO-Dashboard.html'
            try {
                Copy-Item -Path $dashPath -Destination $wugDashPath -Force
                Write-Host "Copied to WUG: $wugDashPath" -ForegroundColor Green
                Write-Host "  Access via WUG web UI: /NmConsole/dashboards/WindowsDiskIO-Dashboard.html" -ForegroundColor Cyan
            }
            catch {
                Write-Warning "Could not copy to NmConsole (run as admin?): $_"
            }
            Deploy-DashboardWebConfig -Path $wugDashDir
        }
    }
    '6' {
        Write-Host "No action taken." -ForegroundColor Gray
    }
    default {
        Write-Warning "Invalid choice '$currentChoice'."
    }
}
} # end foreach actionsToRun

Write-Host ""
Write-Host "=== Disk IO Discovery Complete ===" -ForegroundColor Cyan
Write-Host ""

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAFek7NP+UtGpZq
# MJNEvOAYjPc6zJyh/9FTAIGJpYOPbqCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBG
# DB7oIJYKTO3Okjj5e0tO9CEdu91TES6OMCSV1lDeUzANBgkqhkiG9w0BAQEFAASC
# AgBas5xpgBS7tuLXcFLXFwm7AHtJtyoLwaD5EMxXQVMXRIcdYo4vp9LQiizq4EEG
# o/FQTxlf+W1LsS1j6C182x2hLTeH/SUyFOmUozwCW4Kk9zYjggBy0dDvtmVPAz1X
# x53MpCqW3OI5jbikLuOE9fxcfrSql7nOLA9wWpd+KhvMl8ptcJGOZLzo8BDQONwp
# ea5xGFfuUKWrdqeA1XZUqfgbmImTshBojxeFE+cMz9SNuwuLoBkiDy/Vee9OPIJO
# MpKcf36srttacXty16IIShWVpQpDoA8DVb7RPUTIkfXGiZyImBcoV4DZoIdn7ScU
# uW2c+7usJtf4pnozWuwTyyzj0ieV8+XmxDbSMDjFHkF/Y/Zgk12ax5ldmO6+HJbF
# Opy4QE/MKJmTDSxydis2fLuH0X4LDH4tKrIPy92EkONCRj5XTM0DV4C+kv/u7A9F
# UrsEJNysxCA9pg3bDDpL55As/YT+rY0/E3GKsVcWgalg2wexJlKifbhqHKO0/sji
# QLBiRQvN2tf2jbOiCMVFuXI3gkX659DHm9ei8CjXpKUCG8wOYnjOrAWT7TsZOKRA
# xOF06/ufftnDqDvy6d2xZmPWJ3tRisd+oDa80y6OqSSLm1fOeKyZSKejZmwxWIVi
# srotGqU5//d6GHoJsKf6YspVdKpBx/ppakjDlNND1aEkUKGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTQwMjQyNDhaMC8GCSqGSIb3DQEJBDEiBCBR4K12Pu93
# YWg7ZRMdDGu5tn+ePKz+cu/wgJMQUcWvFTANBgkqhkiG9w0BAQEFAASCAgBEzJfK
# UIUi9wsmj2M2q3axI9r3obqse9nXzvAWcXTfwUiRRLLYka634DVb+9048uXGzav9
# DRGnsSN/CVN+GYc4AcLcDXWLhoBN2G8B9MxjHkW7EDJ4+wQE8hj7vSk6m4dqTbKJ
# oDJJ6cGrIyeWAHn/lA0mG3XNyS+a6wrclfMurn5Cp2hGM8xPWRlBOHK/SlvqYfEq
# IlwPOLjDcolyj75L1iaNe7tgrw0gZxxQdbLzTQABHRotubtaSaj3m4T1MSCpQFyK
# EcKQRPwB50f2ENpE0l7FMzUVrSgiZhWukmHRDATXYIP6PprhHxe7I1JCxTT2U6V8
# hZ2WVHFwZ61lGrz53Lkq6W/j9auEDWBfnRHEXBhk5rRxTBeFdrn80gpgG2oieRr1
# mfegKkqmQwXyzlaBODD3+accqBic7gvINm38M4uZffvjPCrPFcKM3p1cHw4fPmxY
# tg122ruK7Oaf1snYunU1tVJGduvQ/gPU0Wf5Wn0mgtbxwRqr0lJs4Zz7O+Dw+2qX
# ZBqe5u7UlHwqnDVQydHOuT30BWKF5jLlugo9ktLwWgxW/WCPexhhdcZytG9Cqxx+
# kikZLiGLgwQxKyS2/yXW7uHpYD4BEMjH7zIcKuPZKaDs9Hn7uJyI16tYPRuvCRLH
# gjfs1YnSJmH4UYU+dyBqVounc7/Up+0uaOvFEw==
# SIG # End signature block
