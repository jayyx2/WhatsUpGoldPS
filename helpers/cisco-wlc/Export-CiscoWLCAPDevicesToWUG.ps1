#requires -Version 5.1

<#
.SYNOPSIS
    Exports Cisco WLC Access Points as devices to WhatsUp Gold with per-AP SNMP monitors.

.DESCRIPTION
    Reads WLC discovery output (AP inventory from JSONL) and creates/updates AP devices in WhatsUp Gold.
    Each AP becomes a device with:
    - SNMP active monitor for AP admin status (OID 1.3.6.1.4.1.9.9.513.1.1.1.1.38 with per-AP instance)
    - Custom device attributes: WLC_Address, AP_Name, AP_MAC, AP_Model, AP_Serial, AP_Location, etc.

.PARAMETER InputDirectory
    Directory containing discovery output (full/ subdirectory with JSONL files).
    Default: $env:LOCALAPPDATA\WhatsUpGoldPS\DiscoveryHelpers\Output\full

.PARAMETER WLCAddress
    Primary WLC IP address (used for all AP SNMP monitors).

.PARAMETER WUGServer
    WhatsUp Gold server URI. Default: https://192.168.74.74:9644

.PARAMETER WUGCredential
    Credentials for WUG API connection.

.PARAMETER DeviceGroupId
    Device group ID for new AP devices. Default: 0 (Static group)

.PARAMETER SNMPCredentialName
    Name of the SNMP credential in WUG to assign to AP devices. If not specified,
    no SNMP credential is assigned (useful if the device inherits one).

.PARAMETER PlanOutputPath
    Write a CLIXML monitor plan instead of connecting to or modifying WUG.

.PARAMETER PollingIntervalSeconds
    Polling interval for AP active monitor assignments.

.EXAMPLE
    .\Export-CiscoWLCAPDevicesToWUG.ps1 -InputDirectory 'C:\temp\wlc-output\full' `
        -WLCAddress 192.168.1.100 -WUGServer 'https://wug.lab:9644'

.EXAMPLE
    .\Export-CiscoWLCAPDevicesToWUG.ps1 -WLCAddress 192.168.75.33 `
        -SNMPCredentialName 'SNMP v2 - public'

.NOTES
    Requires: WhatsUpGoldPS module, active WUG connection
    Encoding: UTF-8 with BOM
    Author: WhatsUpGoldPS Discovery Framework
#>

[CmdletBinding()]
param(
    [Parameter()]
    [string]$InputDirectory,

    [Parameter(Mandatory)]
    [string]$WLCAddress,

    [Parameter()]
    [string]$WUGServer,

    [Parameter()]
    [pscredential]$WUGCredential,

    [Parameter()]
    [int]$DeviceGroupId = 0,

    [Parameter()]
    [string]$SNMPCredentialName,

    [Parameter()]
    [int]$LimitAPs = 0,

    [Parameter()]
    [ValidateRange(60, 86400)]
    [int]$PollingIntervalSeconds = 300,

    [Parameter()]
    [switch]$DryRun,

    [Parameter()]
    [string]$PlanOutputPath
)

# ============================================================================
# Module / dependency loading
# ============================================================================

if (-not $PlanOutputPath -and -not (Get-Command -Name 'Get-WUGAPIResponse' -ErrorAction SilentlyContinue)) {
    try {
        $repoRoot = Split-Path (Split-Path $PSScriptRoot -Parent) -Parent
        $repoPsd1 = Join-Path $repoRoot 'WhatsUpGoldPS.psd1'
        if (Test-Path $repoPsd1) {
            Import-Module $repoPsd1 -Force -ErrorAction Stop
        }
        else {
            Import-Module WhatsUpGoldPS -ErrorAction Stop
        }
    }
    catch {
        throw "Could not load WhatsUpGoldPS module. $_"
    }
}
if (-not $PlanOutputPath) {
    . (Join-Path $PSScriptRoot '..\discovery\DiscoveryHelpers.ps1')
    if (-not (Get-Command -Name 'Get-WUGAPIResponse' -ErrorAction SilentlyContinue)) {
        . (Join-Path $PSScriptRoot '..\..\functions\Get-WUGAPIResponse.ps1')
    }
}

# Resolve input directory
if ([string]::IsNullOrWhiteSpace($InputDirectory)) {
    $base = Join-Path $env:LOCALAPPDATA 'WhatsUpGoldPS\DiscoveryHelpers\Output'
    $InputDirectory = Join-Path $base 'full'
}

if (-not (Test-Path $InputDirectory)) {
    throw "Input directory not found: $InputDirectory"
}

Write-Verbose "Using input directory: $InputDirectory"
Write-Verbose "WLC Address: $WLCAddress"

# ============================================================================
# STEP 1: Read AP discovery data from JSONL
# ============================================================================

Write-Host ""
Write-Host "Loading AP discovery data..." -ForegroundColor Cyan

$apItems = @()
# Read from wireless-ap-inventory-summary.json (produced by Build-Wireless-Summaries)
# This is in the summary subdirectory of the input directory's parent
$baseDir = Split-Path $InputDirectory -Parent
$summaryDir = Join-Path $baseDir 'summary'
$apInventoryFile = Join-Path $summaryDir 'wireless-ap-inventory-summary.json'

if (-not (Test-Path $apInventoryFile)) {
    throw "AP inventory not found: $apInventoryFile. Run discovery first."
}

Write-Verbose "Reading $apInventoryFile"
try {
    $inventoryBytes = [IO.File]::ReadAllBytes($apInventoryFile)
    if (-not $PlanOutputPath) {
        $provenancePath = Join-Path $summaryDir 'wireless-ap-inventory-provenance.json'
        if (-not (Test-Path -LiteralPath $provenancePath -PathType Leaf)) {
            throw 'Inventory provenance is missing; rerun discovery for this controller before exporting.'
        }
        $provenance = Get-Content -LiteralPath $provenancePath -Raw -Encoding UTF8 -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $inventoryHash = [BitConverter]::ToString($sha.ComputeHash($inventoryBytes)).Replace('-', '') }
        finally { $sha.Dispose() }
        if (-not $provenance -or $provenance.Version -ne 1 -or
            [string]$provenance.Controller -ine $WLCAddress -or
            [string]$provenance.InventorySha256 -cne $inventoryHash) {
            throw 'Inventory provenance does not match the controller and inventory; rerun discovery before exporting.'
        }
    }
    $inventoryJson = [Text.Encoding]::UTF8.GetString($inventoryBytes).TrimStart([char]0xFEFF)
    $apItems = @(foreach ($ap in (ConvertFrom-Json -InputObject $inventoryJson -ErrorAction Stop)) { $ap })
}
catch {
    throw "Error reading AP inventory at ${apInventoryFile}: $($_.Exception.Message)"
}

$apCount = $apItems.Count
Write-Host "  Found $apCount AP(s)" -ForegroundColor Green

if ($apCount -eq 0) {
    if ($PlanOutputPath) {
        Export-Clixml -InputObject @() -LiteralPath $PlanOutputPath -Encoding UTF8
        return
    }
    throw "No AP items found in $apInventoryFile."
}

# ============================================================================
# STEP 2: Build device plan for APs
# ============================================================================

Write-Host ""
Write-Host "Building AP device plan..." -ForegroundColor Cyan

# Sanitize AP names: replace invalid hostname characters
function Sanitize-HostName {
    param([string]$Name)
    # Replace invalid hostname characters (/, \, :, etc.) with hyphens
    return $Name -replace '[/\\:*?"<>|]', '-'
}

$devicePlan = @{}
$seenDeviceNames = @{}

foreach ($ap in $apItems) {
    # Use properties from AP inventory JSON: APName, APMac
    $rawName = if ($ap.APName -and $ap.APName -ne '') { $ap.APName } else { $ap.APMac }
    $sanitizedName = Sanitize-HostName -Name $rawName
    
    $apKey = if ($ap.APMac) { "AP-$($ap.APMac)" } else { "AP-$sanitizedName" }
    $displayName = $sanitizedName
    $apIP = if ($ap.APIPAddress -and $ap.APIPAddress -ne '') { $ap.APIPAddress } else { $WLCAddress }

    if ([string]::IsNullOrWhiteSpace($displayName)) { throw 'AP inventory contains an item without a name or MAC address.' }
    if ($devicePlan.ContainsKey($apKey) -or $seenDeviceNames.ContainsKey($displayName)) {
        throw "AP inventory contains a duplicate identity or device name: '$displayName'."
    }
    if (-not $PlanOutputPath) {
        if ([string]$ap.APMac -notmatch '^(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}$' -or
            [string]$ap.IndexSuffix -notmatch '^\d+(?:\.\d+){5}$') {
            throw "AP '$displayName' is missing a valid MAC address or SNMP index."
        }
        $octets = @($ap.IndexSuffix -split '\.' | ForEach-Object { [int]$_ })
        if (@($octets | Where-Object { $_ -gt 255 }).Count -or
            (($octets | ForEach-Object { '{0:X2}' -f $_ }) -join ':') -ine $ap.APMac) {
            throw "AP '$displayName' has an SNMP index inconsistent with its MAC address."
        }
    }
    $seenDeviceNames[$displayName] = $true
    $devicePlan[$apKey] = @{
        Name      = $displayName
        IP        = $apIP
        WLCIP     = $WLCAddress
        Type      = 'AccessPoint'
        APMac     = $ap.APMac
        APIndex   = if ($ap.IndexSuffix) { $ap.IndexSuffix } else { $ap.APMac }  # Per-AP SNMP instance
        Attrs     = @{}
        Items     = [System.Collections.Generic.List[object]]::new()
    }
    if (-not $PlanOutputPath) {
        $identity = 'CiscoWLC:' + $WLCAddress.ToLowerInvariant() + ':' + ([string]$ap.APMac).ToUpperInvariant()
        $sha = [Security.Cryptography.SHA256]::Create()
        try { $hash = [Convert]::ToBase64String($sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($identity))).TrimEnd('=').Replace('+', '-').Replace('/', '_') }
        finally { $sha.Dispose() }
        $devicePlan[$apKey].Identity = $identity
        $devicePlan[$apKey].WUGName = "$displayName (AP)"
        $devicePlan[$apKey].Address = $apIP
        $devicePlan[$apKey].DeviceType = 'AccessPoint'
        $devicePlan[$apKey].OwnershipMarker = 'WUGDiscovery.CiscoWLC/v1/' + $hash
    }

    $dev = $devicePlan[$apKey]

    # Collect attributes from AP inventory JSON
    $dev.Attrs['AP_Name']        = $rawName  # Store original name in attribute
    $dev.Attrs['AP_MAC']         = if ($ap.APMac) { $ap.APMac } else { 'N/A' }
    $dev.Attrs['AP_Uptime']      = if ($ap.ApUptime) { $ap.ApUptime } else { '' }
    $dev.Attrs['AP_AdminStatus'] = if ($ap.AdminStatus) { $ap.AdminStatus } else { '' }
    $dev.Attrs['AP_PowerStatus'] = if ($ap.PowerStatus) { $ap.PowerStatus } else { '' }
    $dev.Attrs['AP_CpuCurrent']  = if ($ap.CpuCurrentPct) { "$($ap.CpuCurrentPct)%" } else { '' }
    $dev.Attrs['AP_CpuAvg']      = if ($ap.CpuAvgPct) { "$($ap.CpuAvgPct)%" } else { '' }
    $dev.Attrs['AP_MemCurrent']  = if ($ap.MemCurrentPct) { "$($ap.MemCurrentPct)%" } else { '' }
    $dev.Attrs['AP_MemAvg']      = if ($ap.MemAvgPct) { "$($ap.MemAvgPct)%" } else { '' }
    $dev.Attrs['AP_PrimaryController'] = if ($ap.PrimaryControllerAddress) { $ap.PrimaryControllerAddress } else { '' }
    $dev.Attrs['WLC_Address']    = $WLCAddress
    $dev.Attrs['AP_IPAddress']   = if ($ap.APIPAddress) { $ap.APIPAddress } else { '' }
    $dev.Attrs['AP_SNMPInstance'] = if ($ap.IndexSuffix) { $ap.IndexSuffix } else { '1' }  # Store instance for reference

    # Store SNMP instance on device for easy access during monitor assignment
    $dev.SNMPInstance = if ($ap.IndexSuffix) { $ap.IndexSuffix } else { '1' }

    # --- Monitor items ---
    # Active: Shared across all APs (instance passed per-device via Argument)
    
    # Active: AP Admin Status (SNMP health check - up if admin status = 1)
    $dev.Items.Add([PSCustomObject]@{
        Name        = "WUGDiscovery Cisco WLC AP Admin Status"
        ItemType    = 'ActiveMonitor'
        MonitorType = 'SNMP'
    })
}

Write-Host "  Created device plan for $($devicePlan.Count) unique AP(s)" -ForegroundColor Green

$activeMonitorParams = @{
    SnmpOID = '1.3.6.1.4.1.9.9.513.1.1.1.1.38'
    SnmpCheckType = 'constant'
    SnmpValue = '1'
    Timeout = 10
}

# --- Apply limit if specified (for testing) ---
if ($LimitAPs -gt 0 -and $LimitAPs -lt $devicePlan.Count) {
    $limitedPlan = @{}
    $count = 0
    foreach ($key in @($devicePlan.Keys)) {
        if ($count -ge $LimitAPs) { break }
        $limitedPlan[$key] = $devicePlan[$key]
        $count++
    }
    $devicePlan = $limitedPlan
    Write-Host "  Limited to first $LimitAPs AP(s) for testing" -ForegroundColor Yellow
}

if ($PlanOutputPath) {
    $runnerPlan = @(
        foreach ($key in $devicePlan.Keys) {
            $dev = $devicePlan[$key]
            foreach ($item in $dev.Items) {
                [PSCustomObject]@{
                    DeviceName = $dev.Name
                    DeviceIP = $dev.IP
                    ProviderName = 'CiscoWLC'
                    Name = $item.Name
                    ItemType = $item.ItemType
                    MonitorType = $item.MonitorType
                    MonitorParams = $activeMonitorParams.Clone()
                    UniqueKey = "CiscoWLC:${WLCAddress}:$key`:admin"
                    DeviceId = 0
                    Attributes = $dev.Attrs
                    Tags = @('cisco', 'wlc', 'access-point')
                    AssignmentArgument = [string]$dev.SNMPInstance
                    AssignmentComment = [string]$dev.APMac
                    InterfaceAddress = if ($dev.IP -ne $dev.WLCIP) { $dev.WLCIP } else { '' }
                    PollingIntervalSeconds = $PollingIntervalSeconds
                }
            }
        }
    )
    Export-Clixml -InputObject $runnerPlan -LiteralPath $PlanOutputPath -Depth 10 -Encoding UTF8
    return
}

# ============================================================================
# DRY RUN MODE: Show plan without creating anything
# ============================================================================

if ($DryRun) {
    Write-Host ""
    Write-Host "=== DRY RUN MODE - Plan Preview ===" -ForegroundColor Yellow
    Write-Host "Would create $($devicePlan.Count) AP device(s) with the following monitors:" -ForegroundColor Cyan
    Write-Host ""
    
    $uniqueActNames = @()
    $uniquePerfNames = @()
    foreach ($key in @($devicePlan.Keys)) {
        $dev = $devicePlan[$key]
        foreach ($item in @($dev.Items)) {
            if ($item.ItemType -eq 'ActiveMonitor' -and $item.Name -notin $uniqueActNames) {
                $uniqueActNames += $item.Name
            }
            elseif ($item.ItemType -eq 'PerformanceMonitor' -and $item.Name -notin $uniquePerfNames) {
                $uniquePerfNames += $item.Name
            }
        }
    }
    
    Write-Host "Active Monitors to create (SHARED):" -ForegroundColor Green
    foreach ($actName in $uniqueActNames) {
        Write-Host "  - $actName (OID: 1.3.6.1.4.1.9.9.513.1.1.1.1.38, instance per-AP via Argument)" -ForegroundColor Gray
    }
    
    Write-Host ""
    Write-Host "Devices to create:" -ForegroundColor Green
    foreach ($key in @($devicePlan.Keys)) {
        $dev = $devicePlan[$key]
        Write-Host "  - $($dev.Name) @ $($dev.IP) (with $($dev.Items.Count) monitor assignments)" -ForegroundColor Gray
    }
    
    Write-Host ""
    Write-Host "=== End DRY RUN MODE ===" -ForegroundColor Yellow
    Write-Host "Run again WITHOUT -DryRun to create these devices and monitors." -ForegroundColor Cyan
    Write-Host ""
    return
}

# ============================================================================
# STEP 3: Connect to WUG
# ============================================================================

Write-Host ""
Write-Host "Connecting to WhatsUp Gold..." -ForegroundColor Cyan

$baseVariable = Get-Variable -Name WhatsUpServerBaseURI -Scope Global -ErrorAction SilentlyContinue
$connectedBase = if ($baseVariable) { [string]$baseVariable.Value } else { '' }
$requestedUri = $null
if ($WUGServer) {
    $serverText = if ($WUGServer -match '^https?://') { $WUGServer } else { "https://$WUGServer`:9644" }
    if (-not [uri]::TryCreate($serverText, [UriKind]::Absolute, [ref]$requestedUri) -or
        $requestedUri.Scheme -notin @('http', 'https')) { throw 'Invalid WUG server URI.' }
}
if ($connectedBase -and $requestedUri) {
    $connectedUri = [uri]$connectedBase
    if ($connectedUri.Host -ine $requestedUri.Host -or $connectedUri.Port -ne $requestedUri.Port -or
        $connectedUri.Scheme -ine $requestedUri.Scheme) {
        throw 'The existing WUG connection does not match the requested server.'
    }
}
if (-not $connectedBase) {
    if ($WUGCredential) {
        if (-not $requestedUri) { throw 'WUGServer is required with WUGCredential.' }
        Connect-WUGServer -serverUri $requestedUri.Host -Port $requestedUri.Port -Protocol $requestedUri.Scheme `
            -Credential $WUGCredential -IgnoreSSLErrors -DoNotSave -ErrorAction Stop | Out-Null
    }
    else {
        $connection = Resolve-DiscoveryCredential -Name 'WUG.Server' -CredType WUGServer -NonInteractive
        if (-not $connection -or -not $connection.Server -or -not $connection.Credential) {
            throw 'A WUG.Server connection is required in the selected discovery vault.'
        }
        if ($requestedUri -and ($requestedUri.Host -ine $connection.Server -or
            $requestedUri.Port -ne [int]$connection.Port -or $requestedUri.Scheme -ine $connection.Protocol)) {
            throw 'The selected vault WUG.Server does not match the requested server.'
        }
        Connect-WUGServer -serverUri $connection.Server -Port $connection.Port -Protocol $connection.Protocol `
            -Credential $connection.Credential -IgnoreSSLErrors:$connection.IgnoreSSL -DoNotSave -ErrorAction Stop | Out-Null
    }
}

if (-not $global:WhatsUpServerBaseURI) {
    throw 'No WhatsUp Gold connection established. Please use Connect-WUGServer first.'
}

Write-Host "  Connected to $($global:WhatsUpServerBaseURI)" -ForegroundColor Green

$ownedPlan = @(
    foreach ($key in $devicePlan.Keys) { [pscustomobject]$devicePlan[$key] }
)
$ownedMatches = @(Get-WUGDiscoveryOwnedDeviceMatches -DevicePlan $ownedPlan `
    -AttributeName 'DiscoveryHelper.CiscoWLC.Identity' -MarkerPrefix 'WUGDiscovery.CiscoWLC/v1/' -ErrorAction Stop)
if ($ownedMatches.Count -ne $devicePlan.Count) { throw 'WUG returned an incomplete Cisco WLC ownership preflight.' }

# ============================================================================
# STEP 4: Create SNMP active monitor in WUG library
# ============================================================================

Write-Host ""
Write-Host "Creating SNMP monitors in WUG library..." -ForegroundColor Cyan

$stats = @{
    HealthCreated  = 0
    HealthSkipped  = 0
    HealthFailed   = 0
    DevicesCreated = 0
    DevicesFound   = 0
    AttrsUpdated   = 0
    AttrsFailed    = 0
    AssignmentFailed = 0
}

# ---- 4a. Deduplicate active monitors across all devices --------------------
$uniqueActiveMonitors = @{}
foreach ($key in @($devicePlan.Keys)) {
    $dev = $devicePlan[$key]
    foreach ($actItem in @($dev.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' })) {
        $actName = $actItem.Name
        if (-not $actName -or $uniqueActiveMonitors.ContainsKey($actName)) { continue }
        $uniqueActiveMonitors[$actName] = $actItem
    }
}

# ---- 4b. Check for exact monitor names before creating them ------
$existingActiveNames = @{}  # name -> library ID
function Find-WLCActiveMonitor {
    param([string]$Name)
    $pageId = $null
    $seenPages = @{}
    $matches = [System.Collections.Generic.List[object]]::new()
    do {
        $uri = "$($global:WhatsUpServerBaseURI)/api/v1/monitors/-?type=active&view=details&includeSystemMonitors=true&includeCoreMonitors=true&limit=250&search=$([uri]::EscapeDataString($Name))"
        if ($pageId) { $uri += "&pageId=$([uri]::EscapeDataString($pageId))" }
        $result = Get-WUGAPIResponse -Uri $uri -Method GET -ErrorAction Stop
        if (-not $result -or -not $result.PSObject.Properties['data'] -or -not $result.data -or
            -not $result.data.PSObject.Properties['activeMonitors'] -or $result.data.activeMonitors -isnot [array] -or
            ($result.data.PSObject.Properties['errors'] -and @($result.data.errors | Where-Object { $_ }).Count) -or
            -not $result.PSObject.Properties['paging'] -or -not $result.paging -or
            -not $result.paging.PSObject.Properties['size']) {
            throw 'Monitor library response was incomplete or contained errors.'
        }
        foreach ($monitor in @($result.data.activeMonitors)) {
            if ($monitor -and $monitor.name -ieq $Name) { $matches.Add($monitor) }
        }
        $size = 0
        if (-not [int]::TryParse([string]$result.paging.size, [ref]$size) -or $size -ne $result.data.activeMonitors.Count) {
            throw 'Monitor library returned an inconsistent page.'
        }
        $pageId = if ($result.paging.PSObject.Properties['nextPageId']) { [string]$result.paging.nextPageId } else { $null }
        if (-not $pageId -and $size -eq 250) { throw 'Monitor library ended on a full page without a continuation.' }
        if ($pageId) {
            if ($seenPages.ContainsKey($pageId) -or $seenPages.Count -ge 10000) { throw 'Monitor library pagination repeated or exceeded its limit.' }
            $seenPages[$pageId] = $true
        }
    } while ($pageId)
    if ($matches.Count -gt 1) { throw "Multiple monitors are named '$Name'." }
    if (-not $matches.Count) { return }
    $monitor = $matches[0]
    if ($monitor.name -cne $Name -or -not $monitor.PSObject.Properties['monitorTypeInfo'] -or
        -not $monitor.monitorTypeInfo -or
        [string]$monitor.monitorTypeInfo.classId -ine 'd6d02d69-a418-483a-93ea-20dd2af2d135' -or
        -not $monitor.PSObject.Properties['propertyBags'] -or $monitor.propertyBags -isnot [array]) {
        throw "Monitor '$Name' is not the expected SNMP monitor."
    }
    foreach ($entry in @(
        @{ Name = 'SNMP:OID'; Value = $activeMonitorParams.SnmpOID },
        @{ Name = 'SNMP:CheckType'; Value = '0' },
        @{ Name = 'SNMP:Constant-Value'; Value = '1' },
        @{ Name = 'SNMP:Instance'; Value = '' }
    )) {
        $bags = @($monitor.propertyBags | Where-Object { $_.name -ceq $entry.Name })
        if ($bags.Count -ne 1 -or [string]$bags[0].value -cne $entry.Value) {
            throw "Monitor '$Name' has an unexpected '$($entry.Name)' setting."
        }
    }
    return $monitor
}
foreach ($actName in $uniqueActiveMonitors.Keys) {
    try {
        $exact = Find-WLCActiveMonitor -Name $actName
        if ($exact -and $exact.id) { $existingActiveNames[$actName] = [int]$exact.id }
    }
    catch { throw "Could not retrieve active monitor '$actName': $_" }
}

$toCreateActive = @($uniqueActiveMonitors.Keys | Where-Object { -not $existingActiveNames.ContainsKey($_) })
$createdMonitorIds = @{}
$stats.HealthSkipped = $uniqueActiveMonitors.Count - $toCreateActive.Count

# ---- 4c. Create missing active monitors (one at a time) ----------------------
if ($toCreateActive.Count -gt 0) {
    Write-Host "    Creating $($toCreateActive.Count) new active monitor(s)..." -ForegroundColor DarkGray

    foreach ($actName in $toCreateActive) {
        try {
            $monResult = Add-WUGActiveMonitor -Type SNMP -Name $actName @activeMonitorParams -ErrorAction Stop -WarningAction Stop
            if ($monResult -and [int]$monResult -gt 0) {
                $createdMonitorIds[$actName] = [int]$monResult
                $stats.HealthCreated++
                Write-Verbose "Created monitor '$actName' (ID: $monResult)"
            }
        }
        catch {
            Write-Warning "Could not create monitor '$actName'; checking the library again: $_"
        }
    }
}
Write-Host "    Active monitors: $($stats.HealthCreated) created, $($stats.HealthSkipped) existing, $($stats.HealthFailed) failed" -ForegroundColor DarkGray

# ---- 4d. Final check: any monitors still not found? ------
$missingAct = @($uniqueActiveMonitors.Keys | Where-Object { -not $existingActiveNames.ContainsKey($_) })
if ($missingAct.Count -gt 0) {
    Write-Verbose "Re-loading active monitor library to find $($missingAct.Count) missing monitor(s)..."
    try {
        foreach ($actName in $missingAct) {
            $exact = Find-WLCActiveMonitor -Name $actName
            if ($exact -and $exact.id) {
                if ($createdMonitorIds.ContainsKey($actName) -and $createdMonitorIds[$actName] -ne [int]$exact.id) {
                    throw "Created monitor '$actName' does not match the library readback."
                }
                $existingActiveNames[$actName] = [int]$exact.id
            }
        }
    }
    catch { throw "Could not reconcile active monitors: $_" }
    $missingAct = @($uniqueActiveMonitors.Keys | Where-Object { -not $existingActiveNames.ContainsKey($_) })
    if ($missingAct.Count) { throw "Could not resolve active monitor IDs: $($missingAct -join ', ')" }
}

# ============================================================================
# STEP 5: Check for existing devices in WUG (bulk lookup - ONE API call)
# ============================================================================

Write-Host ""
Write-Host "  Checking for existing devices..." -ForegroundColor Cyan

$wugDeviceMap    = @{}   # key -> deviceId (all devices)
$existingDevices = @{}   # key -> deviceId (already in WUG)
$newDeviceKeys   = [System.Collections.Generic.List[string]]::new()
$deviceKeys      = @($devicePlan.Keys)
$devTotal        = $deviceKeys.Count

foreach ($key in $deviceKeys) {
    $dev = $devicePlan[$key]
    $match = @($ownedMatches | Where-Object { $_.Identity -ceq $dev.Identity })
    if ($match.Count -ne 1 -or $match[0].Match -notin @('Existing', 'NotFound')) {
        throw "WUG returned an invalid ownership match for '$($dev.Identity)'."
    }
    if ($match[0].Match -eq 'Existing') {
        $existingDevices[$key] = $match[0].DeviceId
        $wugDeviceMap[$key] = $match[0].DeviceId
        $stats.DevicesFound++
    }
    else {
        $newDeviceKeys.Add($key)
    }
}

Write-Host "    Found $($stats.DevicesFound) existing, $($newDeviceKeys.Count) new to create" -ForegroundColor DarkGray

# ============================================================================
# STEP 6: Create new devices via Add-WUGDeviceTemplate
# ============================================================================

if ($newDeviceKeys.Count -gt 0) {
    Write-Host "  Creating $($newDeviceKeys.Count) devices..." -ForegroundColor Yellow
    $devIdx = 0
    foreach ($key in $newDeviceKeys) {
        $devIdx++
        $dev = $devicePlan[$key]
        $addIP = if ($dev.IP) { $dev.IP } else { '0.0.0.0' }
        $displayName = "$($dev.Name) (AP)"

        Write-Progress -Activity 'Creating devices' `
            -Status "$devIdx / $($newDeviceKeys.Count) - $displayName" `
            -PercentComplete ([Math]::Round(($devIdx / $newDeviceKeys.Count) * 100))

        # Build attributes array
        $devAttrs = @()
        foreach ($attrName in $dev.Attrs.Keys) {
            $attrVal = $dev.Attrs[$attrName]
            if ($attrVal) { $devAttrs += @{ name = $attrName; value = "$attrVal" } }
        }

        # Collect unique active monitor names that exist in library
        $actNames = @()
        $seenActNames = @{}
        foreach ($actItem in @($dev.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' })) {
            if ($actItem.Name -and $existingActiveNames.ContainsKey($actItem.Name) -and -not $seenActNames.ContainsKey($actItem.Name)) {
                $actNames += $actItem.Name
                $seenActNames[$actItem.Name] = $true
            }
        }

        # Skip devices with no monitors to assign
        if ($actNames.Count -eq 0) {
            Write-Verbose "Skipping '$displayName' - no monitors to assign."
            continue
        }

        $devNote = "Cisco WLC AP (auto-created by CiscoWLC discovery)"

        $splat = @{
            displayName            = $displayName
            DeviceAddress          = $addIP
            Hostname               = $dev.Name
            Brand                  = 'Cisco'
            Note                   = $devNote
            NoDefaultActiveMonitor = $true
            Attributes             = @(@{ name = 'DiscoveryHelper.CiscoWLC.Identity'; value = $dev.OwnershipMarker })
        }

        if ($SNMPCredentialName) { $splat['CredentialSNMPv2'] = $SNMPCredentialName }

        try {
            $recheck = @(Get-WUGDiscoveryOwnedDeviceMatches -DevicePlan @([pscustomobject]$dev) `
                -AttributeName 'DiscoveryHelper.CiscoWLC.Identity' -MarkerPrefix 'WUGDiscovery.CiscoWLC/v1/' -ErrorAction Stop)
            if ($recheck.Count -ne 1 -or $recheck[0].Match -ne 'NotFound') {
                throw "WUG device '$displayName' appeared or could not be rechecked."
            }
            $devResult = Add-WUGDeviceTemplate @splat -ErrorAction Stop

            # Detect error arrays: Add-WUGDeviceTemplate returns $result.data.errors
            # (array of objects with .templateId/.messages) on failure, or
            # $result.data (object with .idMap/.errors/.operations/.successful) on success.
            $isErrorResult = $false
            if ($devResult -is [array]) {
                # Error array returned — each element has .templateId and .messages
                $isErrorResult = $true
            } elseif ($devResult -and $devResult.PSObject.Properties['messages']) {
                # Single error object
                $isErrorResult = $true
            }

            if ($devResult -and -not $isErrorResult) {
                $newDeviceId = $null
                if ($devResult.idMap) {
                    $newDeviceId = ($devResult.idMap | Select-Object -First 1).resultId
                } elseif ($devResult.PSObject.Properties['resultId']) {
                    $newDeviceId = $devResult.resultId
                }
                if ($newDeviceId) {
                    $verified = @(Get-WUGDiscoveryOwnedDeviceMatches -DevicePlan @([pscustomobject]$dev) `
                        -AttributeName 'DiscoveryHelper.CiscoWLC.Identity' -MarkerPrefix 'WUGDiscovery.CiscoWLC/v1/' -ErrorAction Stop)
                    if ($verified.Count -ne 1 -or $verified[0].Match -ne 'Existing' -or
                        [string]$verified[0].DeviceId -ne [string]$newDeviceId) {
                        throw "WUG could not verify ownership of newly created device '$displayName'."
                    }
                    $wugDeviceMap[$key] = $newDeviceId
                    $stats.DevicesCreated++
                    Write-Verbose "Created device '$displayName' (ID: $newDeviceId)"
                } else {
                    Write-Warning "Device '$displayName' — API returned success but no device ID."
                }
            } else {
                $errMsgs = @()
                if ($devResult -is [array]) {
                    foreach ($e in $devResult) {
                        if ($e.PSObject.Properties['messages']) { $errMsgs += ($e.messages -join '; ') }
                    }
                } elseif ($devResult -and $devResult.PSObject.Properties['messages']) {
                    $errMsgs += ($devResult.messages -join '; ')
                }
                $errText = if ($errMsgs.Count -gt 0) { $errMsgs -join ' | ' } else { 'Unknown error (no details returned)' }
                
                Write-Warning "Failed to create device '$displayName': $errText. Check WUG before retrying."
            }
        }
        catch {
            Write-Warning "Error creating device '$displayName': $($_.Exception.Message). Check WUG before retrying."
        }
    }

    Write-Progress -Activity 'Creating devices' -Completed
    Write-Host "    Devices: $($stats.DevicesCreated) created" -ForegroundColor Green
}

# ============================================================================
# STEP 6b: Resolve the controller interface for each AP
# ============================================================================

$newlyCreatedKeys = @($newDeviceKeys | Where-Object { $wugDeviceMap.ContainsKey($_) })
function Resolve-WLCMonitorInterfaceId {
    param([int]$DeviceId, [string]$Controller)
    $matches = @(Get-WUGDeviceInterface -DeviceId $DeviceId -Search $Controller -ErrorAction Stop |
        Where-Object { $_ -and ($_.address -eq $Controller -or $_.hostName -eq $Controller) })
    if ($matches.Count -gt 1) { throw "Multiple interfaces match controller '$Controller' on device $DeviceId." }
    if ($matches.Count -eq 0) {
        $controllerIp = $null
        if (-not [System.Net.IPAddress]::TryParse($Controller, [ref]$controllerIp)) {
            $controllerIp = [System.Net.Dns]::GetHostAddresses($Controller) |
                Where-Object { $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork } |
                Select-Object -First 1
            if (-not $controllerIp) { throw "No IPv4 address found for controller '$Controller'." }
        }
        Add-WUGDeviceInterface -DeviceId $DeviceId -Address $controllerIp.ToString() -HostName $Controller -ErrorAction Stop | Out-Null
        $matches = @(Get-WUGDeviceInterface -DeviceId $DeviceId -Search $Controller -ErrorAction Stop |
            Where-Object { $_ -and ($_.address -eq $Controller -or $_.hostName -eq $Controller) })
    }
    if ($matches.Count -ne 1 -or -not $matches[0].interfaceId) {
        throw "Could not resolve controller interface '$Controller' on device $DeviceId."
    }
    return [string]$matches[0].interfaceId
}

function Get-WLCMonitorAssignment {
    param([int]$DeviceId, [int]$MonitorId)
    $matches = [System.Collections.Generic.List[object]]::new()
    $pageId = $null
    $seen = @{}
    do {
        $uri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$DeviceId/monitors/-?type=active&view=status&enabledOnly=false&limit=250&monitorTypeId=$MonitorId"
        if ($pageId) { $uri += '&pageId=' + [uri]::EscapeDataString($pageId) }
        $response = Get-WUGAPIResponse -Uri $uri -Method GET -MaxRetries 0 -ErrorAction Stop
        if (-not $response -or -not $response.PSObject.Properties['data'] -or $response.data -isnot [array] -or
            -not $response.PSObject.Properties['paging'] -or -not $response.paging -or
            -not $response.paging.PSObject.Properties['size'] -or
            ($response.PSObject.Properties['success'] -and $response.success -eq $false) -or
            ($response.PSObject.Properties['errors'] -and @($response.errors | Where-Object { $_ }).Count)) {
            throw 'WUG returned an incomplete monitor assignment response.'
        }
        $size = 0
        if (-not [int]::TryParse([string]$response.paging.size, [ref]$size) -or $size -ne $response.data.Count) {
            throw 'WUG returned an inconsistent monitor assignment page.'
        }
        foreach ($assignment in $response.data) {
            if (-not $assignment -or -not $assignment.PSObject.Properties['monitorTypeId']) { throw 'WUG returned an invalid monitor assignment.' }
            if ([string]$assignment.monitorTypeId -eq [string]$MonitorId) { $matches.Add($assignment) }
        }
        $pageId = if ($response.paging.PSObject.Properties['nextPageId']) { [string]$response.paging.nextPageId } else { $null }
        if (-not $pageId -and $size -eq 250) { throw 'Monitor assignments ended on a full page without a continuation.' }
        if ($pageId) {
            if ($seen.ContainsKey($pageId) -or $seen.Count -ge 10000) { throw 'Monitor assignment pagination repeated or exceeded its limit.' }
            $seen[$pageId] = $true
        }
    } while ($pageId)
    if ($matches.Count -gt 1) { throw "Multiple assignments exist for monitor $MonitorId on device $DeviceId." }
    return $matches.ToArray()
}

function Assert-WLCMonitorAssignment {
    param([int]$DeviceId, [int]$MonitorId, [string]$Argument, [string]$Comment, [string]$InterfaceId)
    $matches = @(Get-WLCMonitorAssignment -DeviceId $DeviceId -MonitorId $MonitorId)
    if ($matches.Count -ne 1 -or -not $matches[0].PSObject.Properties['id'] -or -not $matches[0].id -or
        -not $matches[0].PSObject.Properties['enabled'] -or $matches[0].enabled -ne $true -or
        -not $matches[0].PSObject.Properties['active'] -or -not $matches[0].active) {
        throw "WUG did not confirm an enabled monitor assignment for device $DeviceId."
    }
    $active = $matches[0].active
    foreach ($entry in @(
        @{ Name = 'argument'; Value = $Argument }, @{ Name = 'comment'; Value = $Comment },
        @{ Name = 'interfaceId'; Value = $InterfaceId }, @{ Name = 'pollingIntervalSeconds'; Value = [string]$PollingIntervalSeconds }
    )) {
        if (-not $active.PSObject.Properties[$entry.Name] -or [string]$active.($entry.Name) -cne [string]$entry.Value) {
            throw "WUG did not confirm monitor assignment '$($entry.Name)' for device $DeviceId."
        }
    }
}

# ============================================================================
# STEP 7: Assign monitors with per-AP SNMP instances & comments to new devices
# ============================================================================

if ($newlyCreatedKeys.Count -gt 0) {
    Write-Host "  Assigning SNMP monitors with per-AP instances..."-ForegroundColor Cyan
    $monAssignIdx = 0

    foreach ($key in $newlyCreatedKeys) {
        $monAssignIdx++
        $deviceId = $wugDeviceMap[$key]
        $dev = $devicePlan[$key]
        $displayName = "$($dev.Name) (AP)"
        try { $interfaceId = Resolve-WLCMonitorInterfaceId -DeviceId $deviceId -Controller $dev.WLCIP }
        catch { Write-Warning "Skipping monitor assignment for '$displayName': $_"; $stats.AssignmentFailed++; continue }

        Write-Progress -Activity 'Assigning monitors to new devices' `
            -Status "$monAssignIdx / $($newlyCreatedKeys.Count) - $displayName" `
            -PercentComplete ([Math]::Round(($monAssignIdx / $newlyCreatedKeys.Count) * 100))

        # Assign active monitors with per-AP SNMP instance and comment
        foreach ($actItem in @($dev.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' })) {
            if ($actItem.Name -and $existingActiveNames.ContainsKey($actItem.Name)) {
                $monTemplateId = $existingActiveNames[$actItem.Name]
                $snmpInstance = if ($dev.SNMPInstance) { $dev.SNMPInstance } else { '1' }
                $monComment = "$($dev.APMac)"
                
                try {
                    if (@(Get-WLCMonitorAssignment -DeviceId $deviceId -MonitorId $monTemplateId).Count) {
                        throw "New device $deviceId already has this monitor assignment."
                    }
                    $monAssignResult = Add-WUGActiveMonitorToDevice -DeviceId $deviceId -MonitorId $monTemplateId -Argument $snmpInstance -Comment $monComment -InterfaceId $interfaceId -PollingIntervalSeconds $PollingIntervalSeconds -ErrorAction Stop -WarningAction Stop
                    Assert-WLCMonitorAssignment -DeviceId $deviceId -MonitorId $monTemplateId -Argument $snmpInstance -Comment $monComment -InterfaceId $interfaceId
                    Write-Verbose "Assigned monitor '$($actItem.Name)' to device $deviceId with instance=$snmpInstance and comment"
                }
                catch {
                    Write-Warning "Failed to assign monitor '$($actItem.Name)' to device $deviceId`: $_"
                    $stats.AssignmentFailed++
                }
            }
        }
    }

    Write-Progress -Activity 'Assigning monitors to new devices' -Completed
}

# ============================================================================
# STEP 8: Set device attributes on newly created devices
# ============================================================================

if ($newlyCreatedKeys.Count -gt 0) {
    Write-Host "  Setting device attributes on newly created devices..." -ForegroundColor Cyan
    $attrIdx = 0

    foreach ($key in $newlyCreatedKeys) {
        $attrIdx++
        $deviceId = $wugDeviceMap[$key]
        $dev = $devicePlan[$key]
        $displayName = "$($dev.Name) (AP)"
        Write-Progress -Activity 'Setting attributes on new devices' `
            -Status "$attrIdx / $($newlyCreatedKeys.Count) - $displayName" `
            -PercentComplete ([Math]::Round(($attrIdx / $newlyCreatedKeys.Count) * 100))

        $attributeResult = Sync-WUGDiscoveryDeviceAttributes -DeviceId $deviceId -Attributes $dev.Attrs -Confirm:$false -ErrorAction Stop
        $stats.AttrsUpdated += $attributeResult.Updated
        $stats.AttrsFailed += $attributeResult.Failed
    }

    Write-Progress -Activity 'Setting attributes on new devices' -Completed
}

# ============================================================================
# STEP 9: Handle existing devices (credential + monitor assignment + attributes)
# ============================================================================

if ($existingDevices.Count -gt 0) {
    Write-Host "  Updating $($existingDevices.Count) existing devices (credentials + monitors + attributes)..." -ForegroundColor Cyan
    $existIdx = 0

    foreach ($key in $existingDevices.Keys) {
        $existIdx++
        $deviceId = [int]$existingDevices[$key]
        $dev = $devicePlan[$key]
        $displayName = "$($dev.Name) (AP)"
        try { $interfaceId = Resolve-WLCMonitorInterfaceId -DeviceId $deviceId -Controller $dev.WLCIP }
        catch { Write-Warning "Skipping monitor assignment for '$displayName': $_"; $stats.AssignmentFailed++; continue }

        Write-Progress -Activity 'Updating existing devices' `
            -Status "$existIdx / $($existingDevices.Count) - $displayName" `
            -PercentComplete ([Math]::Round(($existIdx / $existingDevices.Count) * 100))

        # Assign SNMP credential if specified
        if ($SNMPCredentialName) {
            try {
                $credResult = @(Get-WUGCredential -Type snmpv2 -SearchValue $SNMPCredentialName -ErrorAction Stop)
                $credMatch = $credResult | Where-Object { $_.name -eq $SNMPCredentialName } | Select-Object -First 1
                if (-not $credMatch) { throw "SNMP credential '$SNMPCredentialName' was not found." }
                $null = Set-WUGDeviceCredential -DeviceId $deviceId -CredentialId $credMatch.id -Assign -ErrorAction Stop
            }
            catch {
                Write-Warning "SNMP credential assign error for device $deviceId`: $_"
                $stats.AssignmentFailed++
            }
        }

        # Assign active monitors with per-AP SNMP instance and comment
        foreach ($actItem in @($dev.Items | Where-Object { $_.ItemType -eq 'ActiveMonitor' })) {
            if ($actItem.Name -and $existingActiveNames.ContainsKey($actItem.Name)) {
                $monTemplateId = $existingActiveNames[$actItem.Name]
                $snmpInstance = if ($dev.SNMPInstance) { $dev.SNMPInstance } else { '1' }
                $monComment = "$($dev.APMac)"
                
                try {
                    $assignments = @(Get-WLCMonitorAssignment -DeviceId $deviceId -MonitorId $monTemplateId)
                    if ($assignments.Count -eq 1) {
                        $assignmentId = $assignments[0].id
                        if (-not $assignmentId) { throw 'Existing monitor assignment has no ID.' }
                        $body = @{ active = @{ argument = $snmpInstance; comment = $monComment; interfaceId = $interfaceId; pollingIntervalSeconds = $PollingIntervalSeconds } } | ConvertTo-Json -Depth 5
                        $uri = "$($global:WhatsUpServerBaseURI)/api/v1/devices/$deviceId/monitors/$assignmentId"
                        $result = Get-WUGAPIResponse -Uri $uri -Method PUT -Body $body -MaxRetries 0 -ErrorAction Stop
                        if (-not $result.data -or $result.data.successful -ne 1) { throw "WUG did not confirm the assignment update." }
                    }
                    else {
                        $null = Add-WUGActiveMonitorToDevice -DeviceId $deviceId -MonitorId $monTemplateId -Argument $snmpInstance -Comment $monComment -InterfaceId $interfaceId -PollingIntervalSeconds $PollingIntervalSeconds -ErrorAction Stop -WarningAction Stop
                    }
                    Assert-WLCMonitorAssignment -DeviceId $deviceId -MonitorId $monTemplateId -Argument $snmpInstance -Comment $monComment -InterfaceId $interfaceId
                    Write-Verbose "Assigned monitor '$($actItem.Name)' to device $deviceId with instance=$snmpInstance and comment"
                }
                catch {
                    Write-Warning "Failed to assign monitor '$($actItem.Name)' to device $deviceId`: $_"
                    $stats.AssignmentFailed++
                }
            }
        }

        # Update device attributes
        $attributeResult = Sync-WUGDiscoveryDeviceAttributes -DeviceId $deviceId -Attributes $dev.Attrs -Confirm:$false -ErrorAction Stop
        $stats.AttrsUpdated += $attributeResult.Updated
        $stats.AttrsFailed += $attributeResult.Failed
    }
    Write-Progress -Activity 'Updating existing devices' -Completed
}

# ============================================================================
# STEP 10: Summary
# ============================================================================

Write-Host ""
if ($stats.AssignmentFailed -gt 0 -or $stats.AttrsFailed -gt 0 -or $wugDeviceMap.Count -ne $devicePlan.Count) {
    throw "Cisco WLC push incomplete: $($stats.AssignmentFailed) assignment(s) and $($stats.AttrsFailed) attribute update(s) failed; $($wugDeviceMap.Count) of $($devicePlan.Count) devices resolved."
}
Write-Host "Push complete!" -ForegroundColor Green
Write-Host "  Active monitors:  $($stats.HealthCreated) created, $($stats.HealthSkipped) existing, $($stats.HealthFailed) failed" -ForegroundColor White
Write-Host "  Devices:          $($stats.DevicesCreated) created, $($stats.DevicesFound) existing" -ForegroundColor White
Write-Host "  Attributes:       $($stats.AttrsUpdated) set/updated" -ForegroundColor White
Write-Host ""
Write-Host "Done! Devices pushed to WhatsUp Gold." -ForegroundColor Green

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCDUWeKHSx8Xrrim
# r4Ywwiy7TlLP7nbsLyo3/Ff6Mrzg3aCCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBh
# jerg6EgqnIaEhQsaM98KX6SeAsh1Hxxahzw+wvW3RjANBgkqhkiG9w0BAQEFAASC
# AgCBLCe0qzvMdx3V7gqS+tWONf2j6WGkLKY/gkhTA7a6hAJXbg6FWSGyqXmPeCPf
# 8mQ/1LrHWqaJ+N05dzS7ohPjn5mWhij++o/EHNj2bOINUH5Itz8k7F7BqfwykNkg
# Wuf5FQNn9N9i33PhSBoC6Qj8XjihBoljazbtcEAzI5vPxN3ZwvvvhbGx/V+dZ6W8
# XpgM8GUahKgdAzjEoc7dnRJSkbznwgHbm+gflWu7FBZ0aL9/rmXQ91/99C0nnLGH
# /Ou72YV0eGDhpruQOgl3OFsUcpEk228EQvVLVa4K22tJEwjeiA7qA7ZWM67icZi9
# vbjRfusNy7VVfXkss+VYdCH5E9bT9vpcxugIZCiak90CWS4+dtrU47Qwefvvdwa+
# cSF0/Yb5cJhPju4saoyrziUp0cgjqQ9t6VM4+2YkgEZU3nr6C4RMfhF/oUBoSKmC
# g37kbcTbz1aYhWEaEilEs8G1GJeDAWC18xce/aIqFz30LnRX8ZF4Wavo3rh70Zcf
# wY2osmi+RhZvwBKBW9bQINAn/Vfg1U7rjeauQrgAYyx+xIeGmQ98J/AkIn8Meomm
# oOfzXT3pNdARvn8zIUYRsdfc6GH02su1xbiuQ8geknptAm8zdADCsAHRNOq0epRr
# 7W0aPBkZru6neSnaFsUWBX2+epibW0J2jVruQSy3B3zdsaGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMTExNjUyNDNaMC8GCSqGSIb3DQEJBDEiBCA6spwnwOhk
# uJ3yd8mnGQdYaHoUjaRcKYh5h5obS2I8KzANBgkqhkiG9w0BAQEFAASCAgAhJRNh
# emKcCEFnxmtcUY35mSCelLITthv3u2SlwuAhqw/MzRICHCbT/Q0D0qlceVY65cEs
# 48vADxZcRbgYAAJeijXXmYDpJndVz1m7de+f/1pGmK29kl0EExIud6vAUVU6VVyB
# 7W1wbjbC3Ecn0lMTkLLUhWIsyYD6GTkPFX23doK5u88VSGoyRJQPpOGF7W7rLyTg
# 4EpfzzgEED8BvUL+HDP8Xib7UaBYS/hraHA0ILQNGSleQZgOg5Tw5Om4UFD+02qD
# DW9tRCvbotj7lED3ro8IjQYPGPS1X1MMl49IOIrb2hdN1jeb1951Ccs2DFatXkXt
# 2SMevYtAt4K+vRtqXUUKeFqoquFoivw2DGvjFolXIi7x2S0FwPlFvkIPC/0qvX2i
# KnjDSwCLEcQeXUe5g440k9ZiUTZFKrmTygTTNEviTpHA0QQmTmd7W0kFjtZ9zANp
# hQWGpNTMKYoscjgiyWnzGjPxLTbt+EU9AJBRpqZR5vAkkm5ck85KzvwZxlg8zmx8
# RxmxQQKfG4jjGBalp+J3Z7VJTHf8lu2NmlWwGU0N+8bwiK+CHpOSyhk61qU13WdE
# LPJmsXkoRg4OmMKRbw+FidhyPUQqXhL+Swx2rYZgMrQ/WHVhLIAM5xSLKz1YbKAg
# PPSoWZAQf1a5NRRqKZM1G1GOY8NOoeDprCM01g==
# SIG # End signature block
