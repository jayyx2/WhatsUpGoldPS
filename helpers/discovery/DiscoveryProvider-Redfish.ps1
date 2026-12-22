<#
.SYNOPSIS
    Redfish discovery provider for WhatsUpGoldPS.

.DESCRIPTION
    Discovers server hardware through the DMTF Redfish API exposed by BMCs such as
    HPE iLO, Dell iDRAC, and Lenovo XCC, and builds a WhatsUp Gold monitor plan from
    what the board reports: system, chassis and component health, power state,
    power draw, temperature sensors, and fans.

    Everything is expressed as WhatsUp Gold REST API monitors rather than the native
    Redfish monitor type. That choice is measured, not stylistic: the native type
    resolved only four subsystems on iLO 4 (system, chassis, temperature, fan) and
    returned Unknown for processors, memory, disks and power supplies regardless of
    the assignment argument, because iLO 4 publishes those as vendor types such as
    HpMemory and HpSmartStorageDiskDrive rather than the standard Redfish schema.
    REST API monitors read the JSON directly and so cover every component.

    Monitor URLs use the %Device.Address percent variable, so one library monitor
    serves every BMC of the same model instead of one set per host. Note there is no
    closing percent: %Device.Address% does not expand and the monitor fails.

    Authentication comes from a REST API credential assigned to the device, so no
    Authorization header is stored in the monitor definition.

    Schema differences are handled rather than assumed. iLO 4 reports Redfish 1.0.0,
    where a fan is `FanName`/`CurrentReading` instead of `Name`/`Reading`, component
    roll-ups are `Status.HealthRollUp` while leaf resources use `Status.Health`, and
    a DIMM reports `DIMMStatus` rather than a Status block.

    Sensor counts are capped. A single Gen9 chassis exposes 37 temperature sensors,
    which would otherwise turn into 37 monitors per server.

.NOTES
    Author: Jason Alberino (jason@wug.ninja)
    Verified against: HPE ProLiant DL360 Gen9, iLO 4 v2.82, Redfish 1.0.0
#>

. (Join-Path $PSScriptRoot '..\DiscoveryCertificateValidation.ps1')

# Caps applied per chassis so a large sensor list cannot flood the monitor library.
$script:RedfishMaxTempSensors = 12
$script:RedfishMaxFans = 8
$script:RedfishMaxDisks = 12
$script:RedfishMaxPsus = 4

# WUG expands this at poll time; the absence of a closing percent is deliberate.
$script:RedfishAddressToken = '%Device.Address'

# A comparison entry is a DOWN condition. ComparisonType 3 is "does not contain",
# so this reads: report down when the value is not the expected one.
function New-RedfishDownIfNot {
    <#
    .SYNOPSIS
        Builds a WUG ComparisonList that trips when a JSON value is not as expected.
    .DESCRIPTION
        The property is CompareValue; ComparisonValue and Value are both silently
        ignored by the API and leave the monitor permanently down.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$JsonPath,
        [Parameter(Mandatory = $true)][string]$Expected
    )

    $entry = '{"JsonPathQuery":"' + $JsonPath + '","AttributeType":1,"ComparisonType":3,"CompareValue":"' + $Expected + '"}'
    return "[$entry]"
}


function Get-RedfishValue {
    <#
    .SYNOPSIS
        Reads the first property that exists from a list of candidate names.
    .DESCRIPTION
        Redfish property names moved between schema versions, so each value is
        looked up through the names used by both the current and legacy shapes.
    #>
    [CmdletBinding()]
    param(
        # Not mandatory: most walked resources legitimately lack the parent object.
        [AllowNull()]$InputObject,
        [Parameter(Mandatory = $true)][string[]]$Names,
        $Default = $null
    )

    if ($null -eq $InputObject) { return $Default }
    foreach ($name in $Names) {
        $prop = $InputObject.PSObject.Properties[$name]
        if ($prop -and $null -ne $prop.Value -and "$($prop.Value)" -ne '') { return $prop.Value }
    }
    return $Default
}

function Get-RedfishHealth {
    <#
    .SYNOPSIS
        Returns a Status block's health, tolerating the legacy HealthRollUp spelling.
    #>
    [CmdletBinding()]
    param($Status)

    return [string](Get-RedfishValue -InputObject $Status -Names @('Health', 'HealthRollUp', 'HealthRollup') -Default '')
}

function Invoke-RedfishRequest {
    <#
    .SYNOPSIS
        Performs a GET against a Redfish endpoint using Basic authentication.
    .PARAMETER BaseUri
        Scheme and host of the BMC, for example https://10.0.0.5.
    .PARAMETER Path
        Absolute Redfish path or a full URL.
    .PARAMETER AuthHeader
        Pre-built Basic authorization header value.
    .PARAMETER TimeoutSec
        Per-request timeout. BMCs are slow, so this defaults generously.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$BaseUri,
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$AuthHeader,
        [int]$TimeoutSec = 30
    )

    $uri = if ($Path -like 'http*') { $Path } else { "$BaseUri$Path" }
    # OData-Version suppresses iLO 4's case-colliding legacy properties in JSON responses.
    $headers = @{ Authorization = $AuthHeader; Accept = 'application/json'; 'OData-Version' = '4.0' }
    $parameters = @{
        Uri         = $uri
        Headers     = $headers
        Method      = 'GET'
        TimeoutSec  = $TimeoutSec
        ErrorAction = 'Stop'
    }
    $pinnedCertificateSha256 = if ($ctx.PinnedCertificateSha256) { [string]$ctx.PinnedCertificateSha256 } else { $null }
    if ($pinnedCertificateSha256) {
        return Invoke-WUGPinnedHttpRequest -Uri $uri -Method GET -Headers $headers -CertificatePin $pinnedCertificateSha256
    }
    $oldCallback = [Net.ServicePointManager]::ServerCertificateValidationCallback
    try {
        if ($PSVersionTable.PSVersion.Major -ge 6) {
            $parameters.SkipCertificateCheck = $true
        }
        else {
            [Net.ServicePointManager]::ServerCertificateValidationCallback = Get-DiscoveryIgnoreCertificateCallback
        }
        return Invoke-RestMethod @parameters
    }
    finally {
        if ($PSVersionTable.PSVersion.Major -lt 6) {
            [Net.ServicePointManager]::ServerCertificateValidationCallback = $oldCallback
        }
    }
}

function Get-RedfishVendorProfile {
    <#
    .SYNOPSIS
        Returns the quirks for a BMC vendor.

    .DESCRIPTION
        Vendors diverge in where they hang sub-resources and what they call fields.
        Rather than special-casing vendors throughout the provider, the differences are
        collected here and the rest of the code reads the profile.

    .PARAMETER ServiceRoot
        The parsed /redfish/v1/ document.

    .EXAMPLE
        $vp = Get-RedfishVendorProfile -ServiceRoot $root
        $vp.Vendor
    #>
    [CmdletBinding()]
    param($ServiceRoot)

    $oemKeys = @()
    if ($ServiceRoot -and $ServiceRoot.Oem) { $oemKeys = @($ServiceRoot.Oem.PSObject.Properties.Name) }
    $vendorKey = ($oemKeys | Select-Object -First 1)

    $vp = [ordered]@{
        Vendor       = if ($vendorKey) { [string]$vendorKey } else { 'Unknown' }
        Family       = 'Generic'
        # Paths worth probing directly because some firmware does not link them.
        ExtraPaths   = @()
        # Branches that are large and carry no monitoring value.
        SkipPattern  = '/JsonSchemas|/Registries|/LogServices/[^/]+/Entries|/SessionService/Sessions|/AccountService|/Tasks|/UpdateService|\$metadata|/Schemas|/Sessions'
        # Type names for the same component differ per vendor, so each concept lists its aliases.
        ProcessorType = @('Processor')
        MemoryType    = @('Memory', 'HpMemory', 'DellMemory')
        DriveType     = @('Drive', 'HpSmartStorageDiskDrive', 'PhysicalDrive')
        VolumeType    = @('Volume', 'HpSmartStorageLogicalDrive', 'LogicalDrive')
        ControllerType = @('Storage', 'StorageController', 'HpSmartStorageArrayController')
        PsuType       = @('PowerSupply', 'HpPowerSupply')
    }

    switch -Regex ($vp.Vendor) {
        '^Hp' {
            $vp.Family = 'HPE'
            # iLO hides the interesting collections behind Oem.Hp.links rather than @odata.id.
            $vp.ExtraPaths = @(
                '/redfish/v1/Systems/1/Processors/'
                '/redfish/v1/Systems/1/Memory/'
                '/redfish/v1/Systems/1/SmartStorage/ArrayControllers/'
                '/redfish/v1/Systems/1/NetworkAdapters/'
                '/redfish/v1/Systems/1/PCIDevices/'
            )
        }
        '^Dell' {
            $vp.Family = 'Dell'
            # iDRAC links Storage conventionally but buries the per-controller drives.
            $vp.ExtraPaths = @('/redfish/v1/Systems/System.Embedded.1/Storage/')
        }
        '^Lenovo' { $vp.Family = 'Lenovo' }
        '^Supermicro' { $vp.Family = 'Supermicro' }
        default { $vp.Family = 'Generic' }
    }

    return [PSCustomObject]$vp
}

function Invoke-RedfishWalk {
    <#
    .SYNOPSIS
        Walks a Redfish service and returns every resource it can reach.

    .DESCRIPTION
        Equivalent in spirit to an SNMP walk: start at the service root and follow every
        reference until the tree is exhausted.

        Redfish 1.0 firmware such as iLO 4 links most of its tree through legacy
        "href" entries rather than "@odata.id", so both styles are followed. Without that,
        a walk of a DL360 Gen9 reaches 30 resources and misses processors, memory and
        storage entirely.

        Paths are compared case-insensitively because the same resource is published with
        different casing on some firmware.

    .PARAMETER BaseUri
        Scheme and host of the BMC.

    .PARAMETER AuthHeader
        Basic authorization header value.

    .PARAMETER VendorProfile
        Vendor profile from Get-RedfishVendorProfile, supplying skip patterns and extra paths.

    .PARAMETER MaxDepth
        How far to follow references. Default 8.

    .PARAMETER MaxResources
        Safety ceiling on the number of resources fetched. Default 400.

    .PARAMETER RequireComplete
        Throw if the resource ceiling prevents the walk from processing reachable resources.

    .EXAMPLE
        $walk = Invoke-RedfishWalk -BaseUri 'https://10.0.0.5' -AuthHeader $h -VendorProfile $vp
        $walk | Where-Object { $_.Health -and $_.Health -ne 'OK' }

    .OUTPUTS
        One object per resource with Path, Type, Id, Name, Health, State and the raw document.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$BaseUri,
        [Parameter(Mandatory = $true)][string]$AuthHeader,
        [Parameter()]$VendorProfile,
        [int]$MaxDepth = 8,
        [int]$MaxResources = 400,
        [switch]$RequireComplete
    )

    if (-not $VendorProfile) { $VendorProfile = [PSCustomObject]@{ SkipPattern = '/JsonSchemas|/Registries'; ExtraPaths = @() } }

    $visited = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
    $resources = New-Object 'System.Collections.Generic.List[object]'
    $queue = New-Object 'System.Collections.Generic.Queue[object]'

    $queue.Enqueue(@{ Path = '/redfish/v1/'; Depth = 0 })
    foreach ($extra in @($VendorProfile.ExtraPaths)) { $queue.Enqueue(@{ Path = $extra; Depth = 1 }) }

    while ($queue.Count -gt 0 -and $resources.Count -lt $MaxResources) {
        $node = $queue.Dequeue()
        $path = [string]$node.Path
        if (-not $path) { continue }
        # Firmware publishes the same resource with and without a trailing slash; one fetch is enough.
        $key = $path.TrimEnd('/')
        if ($visited.Contains($key)) { continue }
        [void]$visited.Add($key)
        if ($node.Depth -gt $MaxDepth) { continue }
        if ($VendorProfile.SkipPattern -and $path -match $VendorProfile.SkipPattern) { continue }

        try { $doc = Invoke-RedfishRequest -BaseUri $BaseUri -Path $path -AuthHeader $AuthHeader -TimeoutSec 20 }
        catch { Write-Verbose "Redfish walk: $path unreachable"; continue }

        $odataType = [string](Get-RedfishValue -InputObject $doc -Names @('@odata.type') -Default '')
        $shortType = ($odataType -replace '^#', '') -replace '\..*$', ''

        $resources.Add([PSCustomObject]@{
                Path     = $path
                Type     = $shortType
                Id       = [string](Get-RedfishValue -InputObject $doc -Names @('Id') -Default '')
                Name     = [string](Get-RedfishValue -InputObject $doc -Names @('Name', 'FanName') -Default '')
                Health   = Get-RedfishHealth -Status $doc.Status
                State    = [string](Get-RedfishValue -InputObject $doc.Status -Names @('State') -Default '')
                Depth    = $node.Depth
                Document = $doc
            })

        # Follow modern and legacy references alike.
        $json = $doc | ConvertTo-Json -Depth 12 -Compress
        foreach ($pattern in @('"@odata\.id"\s*:\s*"([^"]+)"', '"href"\s*:\s*"([^"]+)"')) {
            foreach ($match in [regex]::Matches($json, $pattern)) {
                $child = $match.Groups[1].Value
                if (-not $child -or $child -notlike '/redfish/*') { continue }
                if ($visited.Contains($child.TrimEnd('/'))) { continue }
                $queue.Enqueue(@{ Path = $child; Depth = $node.Depth + 1 })
            }
        }
    }

    if ($RequireComplete -and $queue.Count -gt 0) {
        $pendingPaths = @($queue.ToArray() | Where-Object {
                $_.Path -and $_.Depth -le $MaxDepth -and
                    (-not $VendorProfile.SkipPattern -or $_.Path -notmatch $VendorProfile.SkipPattern) -and
                    -not $visited.Contains(([string]$_.Path).TrimEnd('/'))
            })
        if ($pendingPaths.Count -gt 0) {
            throw "Redfish walk was incomplete: reached the resource limit of $MaxResources with $($pendingPaths.Count) reachable resource(s) still queued."
        }
    }

    Write-Verbose "Redfish walk reached $($resources.Count) resource(s)."
    return $resources
}

function Select-RedfishWalkType {
    <#
    .SYNOPSIS
        Picks walked resources whose @odata.type matches any of a set of vendor aliases.
    .DESCRIPTION
        Collections are excluded, because a collection carries no component of its own and
        would otherwise be counted alongside its members.
    #>
    [CmdletBinding()]
    param(
        [Parameter()][object[]]$Walk,
        [Parameter(Mandatory = $true)][string[]]$TypeNames
    )

    $matched = @()
    foreach ($resource in @($Walk)) {
        $type = [string]$resource.Type
        if (-not $type -or $type -like '*Collection') { continue }
        foreach ($name in $TypeNames) {
            if ($type -eq $name) { $matched += $resource; break }
        }
    }
    return $matched
}

function Get-RedfishInventory {
    <#
    .SYNOPSIS
        Reads systems, chassis, and managers from a Redfish service root.

    .DESCRIPTION
        By default the whole service is walked, which reaches components that firmware does
        not link through the standard collections. On an iLO 4 DL360 Gen9 the walk returns
        129 resources against the 30 a conventional traversal finds, picking up processors,
        DIMMs, drives and the array controller that would otherwise be invisible.

        The walk is the only fetch: systems, chassis, managers and component counts are all
        derived from what it returned, so nothing is requested twice.

        Pass -NoDeepWalk to fall back to targeted requests for the standard collections.
        That is roughly four times faster but sees only what the firmware links conventionally.

    .PARAMETER TargetAddress
        BMC address or hostname.

    .PARAMETER Credential
        BMC account with read access.

    .PARAMETER Protocol
        http or https. Default https.

    .PARAMETER Port
        API port. Default 443.

    .PARAMETER NoDeepWalk
        Skip the full walk and probe only the standard collections.

    .PARAMETER WalkMaxResources
        Ceiling on resources fetched during the walk. Default 400.

    .PARAMETER WalkMaxDepth
        How far the walk follows references. Default 8.

    .PARAMETER RequireComplete
        Fail if the deep walk is capped before all reachable resources are processed.

    .EXAMPLE
        Get-RedfishInventory -TargetAddress 192.168.1.99 -Credential $cred

    .EXAMPLE
        # Faster, shallower: standard collections only.
        Get-RedfishInventory -TargetAddress 192.168.1.99 -Credential $cred -NoDeepWalk
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$TargetAddress,
        [Parameter(Mandatory = $true)][System.Management.Automation.PSCredential]$Credential,
        [string]$Protocol = 'https',
        [int]$Port = 443,
        [switch]$NoDeepWalk,
        [int]$WalkMaxResources = 400,
        [int]$WalkMaxDepth = 8,
        [switch]$RequireComplete
    )

    if ($RequireComplete -and $NoDeepWalk) {
        throw 'A complete Redfish inventory cannot be verified when the deep walk is disabled.'
    }

    if ([System.Net.ServicePointManager]::SecurityProtocol -notmatch 'Tls12') {
        [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor [System.Net.SecurityProtocolType]::Tls12
    }

    $defaultPort = if ($Protocol -eq 'https') { 443 } else { 80 }
    $baseUri = if ($Port -eq $defaultPort) { "${Protocol}://${TargetAddress}" } else { "${Protocol}://${TargetAddress}:${Port}" }

    $plain = $Credential.GetNetworkCredential().Password
    $pair = [System.Convert]::ToBase64String([System.Text.Encoding]::ASCII.GetBytes("$($Credential.UserName):$plain"))
    $authHeader = "Basic $pair"

    $root = Invoke-RedfishRequest -BaseUri $baseUri -Path '/redfish/v1/' -AuthHeader $authHeader
    $vendorProfile = Get-RedfishVendorProfile -ServiceRoot $root

    $walk = @()
    if (-not $NoDeepWalk) {
        $walk = @(Invoke-RedfishWalk -BaseUri $baseUri -AuthHeader $authHeader -VendorProfile $vendorProfile `
                -MaxDepth $WalkMaxDepth -MaxResources $WalkMaxResources -RequireComplete:$RequireComplete)
    }

    $inventory = [PSCustomObject]@{
        BaseUri        = $baseUri
        AuthHeader     = $authHeader
        RedfishVersion = [string](Get-RedfishValue -InputObject $root -Names @('RedfishVersion') -Default 'unknown')
        Vendor         = $vendorProfile.Vendor
        VendorProfile  = $vendorProfile
        Walk           = $walk
        Systems        = @()
        Chassis        = @()
        Managers       = @()
    }

    if ($walk.Count -gt 0) {
        foreach ($pair in @(
                @{ Name = 'Systems'; Type = 'ComputerSystem' }
                @{ Name = 'Chassis'; Type = 'Chassis' }
                @{ Name = 'Managers'; Type = 'Manager' }
            )) {
            $inventory.($pair.Name) = @(Select-RedfishWalkType -Walk $walk -TypeNames @($pair.Type) |
                    ForEach-Object { $_.Document })
        }
    }

    # Either the walk was declined, or firmware published no @odata.type to match on.
    foreach ($collectionName in @('Systems', 'Chassis', 'Managers')) {
        if (@($inventory.$collectionName).Count -gt 0) { continue }

        $collection = $root.PSObject.Properties[$collectionName]
        if (-not $collection -or -not $collection.Value) { continue }

        $odataId = Get-RedfishValue -InputObject $collection.Value -Names @('@odata.id') -Default $null
        if (-not $odataId) { continue }

        try { $list = Invoke-RedfishRequest -BaseUri $baseUri -Path $odataId -AuthHeader $authHeader }
        catch {
            Write-Warning "Redfish: could not read $collectionName from ${TargetAddress}: $($_.Exception.Message)"
            continue
        }

        $members = @()
        foreach ($member in @($list.Members)) {
            $memberId = Get-RedfishValue -InputObject $member -Names @('@odata.id') -Default $null
            if (-not $memberId) { continue }
            try { $members += (Invoke-RedfishRequest -BaseUri $baseUri -Path $memberId -AuthHeader $authHeader) }
            catch { Write-Warning "Redfish: could not read ${memberId}: $($_.Exception.Message)" }
        }
        $inventory.$collectionName = $members
    }

    if (@($inventory.Systems).Count -eq 0 -and @($inventory.Chassis).Count -eq 0) {
        throw "Redfish service at $TargetAddress returned no systems or chassis."
    }

    $facts = [ordered]@{
        Processors         = @()
        MemoryCount        = 0
        StorageControllers = @()
        DriveCount         = 0
        VolumeCount        = 0
        EthernetCount      = 0
        ManagerHostName    = ''
        ManagerFqdn        = ''
        ManagerMac         = ''
        WalkResourceCount  = $walk.Count
        Unhealthy          = @()
    }

    $firstSystem = @($inventory.Systems) | Select-Object -First 1

    if ($walk.Count -gt 0) {
        foreach ($proc in (Select-RedfishWalkType -Walk $walk -TypeNames $vendorProfile.ProcessorType)) {
            $doc = $proc.Document
            $facts.Processors += [PSCustomObject]@{
                Id      = [string](Get-RedfishValue -InputObject $doc -Names @('Id') -Default '')
                Model   = [string](Get-RedfishValue -InputObject $doc -Names @('Model') -Default '')
                Cores   = [string](Get-RedfishValue -InputObject $doc -Names @('TotalCores') -Default '')
                Threads = [string](Get-RedfishValue -InputObject $doc -Names @('TotalThreads') -Default '')
                Socket  = [string](Get-RedfishValue -InputObject $doc -Names @('Socket') -Default '')
            }
        }

        # Empty DIMM slots are published as resources too, so only populated ones are counted.
        $facts.MemoryCount = @(Select-RedfishWalkType -Walk $walk -TypeNames $vendorProfile.MemoryType | Where-Object {
                $size = Get-RedfishValue -InputObject $_.Document -Names @('CapacityMiB', 'SizeMB', 'SizeMiB') -Default 0
                $status = [string](Get-RedfishValue -InputObject $_.Document -Names @('DIMMStatus', 'MemoryDeviceType') -Default '')
                ([double]$size -gt 0) -and ($status -ne 'NotPresent') -and ($status -ne 'Absent')
            }).Count

        $facts.DriveCount = @(Select-RedfishWalkType -Walk $walk -TypeNames $vendorProfile.DriveType).Count
        $facts.VolumeCount = @(Select-RedfishWalkType -Walk $walk -TypeNames $vendorProfile.VolumeType).Count

        # Manager NICs live in the same collection type as host NICs; only host NICs are counted.
        $facts.EthernetCount = @(Select-RedfishWalkType -Walk $walk -TypeNames @('EthernetInterface') |
                Where-Object { $_.Path -notmatch '/Managers/' }).Count

        foreach ($ctrl in (Select-RedfishWalkType -Walk $walk -TypeNames $vendorProfile.ControllerType)) {
            $doc = $ctrl.Document
            # HPE nests the controller firmware as Current.VersionString.
            $firmware = Get-RedfishValue -InputObject $doc -Names @('FirmwareVersion') -Default ''
            if ($firmware -and $firmware -isnot [string]) {
                $current = Get-RedfishValue -InputObject $firmware -Names @('Current') -Default $null
                $firmware = [string](Get-RedfishValue -InputObject $current -Names @('VersionString', 'Version') -Default '')
            }
            $facts.StorageControllers += [PSCustomObject]@{
                Model    = [string](Get-RedfishValue -InputObject $doc -Names @('Model') -Default '')
                Firmware = [string]$firmware
                Health   = Get-RedfishHealth -Status $doc.Status
            }
        }

        $facts.Unhealthy = @($walk | Where-Object {
                $_.Health -and $_.Health -ne 'OK' -and $_.Health -ne 'Enabled'
            } | ForEach-Object {
                $who = if ($_.Name) { $_.Name } else { $_.Type }
                "$who=$($_.Health)"
            })
    }
    elseif ($firstSystem) {
        $systemPath = [string](Get-RedfishValue -InputObject $firstSystem -Names @('@odata.id') -Default '/redfish/v1/Systems/1/')
        $systemPath = $systemPath.TrimEnd('/')

        foreach ($proc in (Get-RedfishMembers -BaseUri $baseUri -AuthHeader $authHeader -Path "$systemPath/Processors/")) {
            $facts.Processors += [PSCustomObject]@{
                Id      = [string](Get-RedfishValue -InputObject $proc -Names @('Id') -Default '')
                Model   = [string](Get-RedfishValue -InputObject $proc -Names @('Model') -Default '')
                Cores   = [string](Get-RedfishValue -InputObject $proc -Names @('TotalCores') -Default '')
                Threads = [string](Get-RedfishValue -InputObject $proc -Names @('TotalThreads') -Default '')
                Socket  = [string](Get-RedfishValue -InputObject $proc -Names @('Socket') -Default '')
            }
        }

        $facts.MemoryCount = @(Get-RedfishMembers -BaseUri $baseUri -AuthHeader $authHeader -Path "$systemPath/Memory/" -IdsOnly).Count
        $facts.EthernetCount = @(Get-RedfishMembers -BaseUri $baseUri -AuthHeader $authHeader -Path "$systemPath/EthernetInterfaces/" -IdsOnly).Count

        # HPE exposes array controllers under SmartStorage; others use the standard Storage collection.
        foreach ($path in @("$systemPath/SmartStorage/ArrayControllers/", "$systemPath/Storage/")) {
            $controllers = @(Get-RedfishMembers -BaseUri $baseUri -AuthHeader $authHeader -Path $path)
            if ($controllers.Count -eq 0) { continue }
            foreach ($ctrl in $controllers) {
                $firmware = Get-RedfishValue -InputObject $ctrl -Names @('FirmwareVersion') -Default ''
                if ($firmware -and $firmware -isnot [string]) {
                    $current = Get-RedfishValue -InputObject $firmware -Names @('Current') -Default $null
                    $firmware = [string](Get-RedfishValue -InputObject $current -Names @('VersionString', 'Version') -Default '')
                }
                $facts.StorageControllers += [PSCustomObject]@{
                    Model    = [string](Get-RedfishValue -InputObject $ctrl -Names @('Model') -Default '')
                    Firmware = [string]$firmware
                    Health   = Get-RedfishHealth -Status $ctrl.Status
                }
                $ctrlPath = [string](Get-RedfishValue -InputObject $ctrl -Names @('@odata.id') -Default '')
                if ($ctrlPath) {
                    $facts.DriveCount += @(Get-RedfishMembers -BaseUri $baseUri -AuthHeader $authHeader -Path "$($ctrlPath.TrimEnd('/'))/DiskDrives/" -IdsOnly).Count
                    $facts.VolumeCount += @(Get-RedfishMembers -BaseUri $baseUri -AuthHeader $authHeader -Path "$($ctrlPath.TrimEnd('/'))/LogicalDrives/" -IdsOnly).Count
                }
            }
            break
        }
    }

    $firstManager = @($inventory.Managers) | Select-Object -First 1
    if ($firstManager) {
        $mgrPath = [string](Get-RedfishValue -InputObject $firstManager -Names @('@odata.id') -Default '/redfish/v1/Managers/1/')
        foreach ($nic in (Get-RedfishMembers -BaseUri $baseUri -AuthHeader $authHeader -Path "$($mgrPath.TrimEnd('/'))/EthernetInterfaces/")) {
            $hostName = [string](Get-RedfishValue -InputObject $nic -Names @('HostName') -Default '')
            if (-not $hostName) { continue }
            $facts.ManagerHostName = $hostName
            $facts.ManagerFqdn = [string](Get-RedfishValue -InputObject $nic -Names @('FQDN') -Default '')
            $facts.ManagerMac = [string](Get-RedfishValue -InputObject $nic -Names @('MacAddress', 'PermanentMACAddress') -Default '')
            break
        }
    }

    $inventory | Add-Member -NotePropertyName 'Facts' -NotePropertyValue ([PSCustomObject]$facts) -Force
    return $inventory
}

function Get-RedfishMembers {
    <#
    .SYNOPSIS
        Expands a Redfish collection into its member resources.
    .DESCRIPTION
        Returns an empty array when the collection is absent, because sub-collections
        vary by vendor and a missing one is normal rather than an error.
    .PARAMETER IdsOnly
        Skip fetching each member; useful when only the count is needed.
    #>
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$BaseUri,
        [Parameter(Mandatory = $true)][string]$AuthHeader,
        [Parameter(Mandatory = $true)][string]$Path,
        [switch]$IdsOnly
    )

    try { $list = Invoke-RedfishRequest -BaseUri $BaseUri -Path $Path -AuthHeader $AuthHeader }
    catch { return @() }

    # An absent Members property must not count as one member: @($null).Count is 1.
    $members = @($list.Members | Where-Object { $null -ne $_ })
    if ($IdsOnly) { return $members }

    $expanded = @()
    foreach ($member in $members) {
        $id = Get-RedfishValue -InputObject $member -Names @('@odata.id') -Default $null
        if (-not $id) { continue }
        try { $expanded += (Invoke-RedfishRequest -BaseUri $BaseUri -Path $id -AuthHeader $AuthHeader) }
        catch { Write-Verbose "Redfish: could not read $id" }
    }
    return $expanded
}

Register-DiscoveryProvider -Name 'Redfish' `
    -MatchAttribute 'DiscoveryHelper.Redfish' `
    -AuthType 'BasicAuth' `
    -DefaultPort 443 `
    -DefaultProtocol 'https' `
    -DiscoverScript {
    param($ctx)

    $items = @()
    $targetAddress = $ctx.DeviceIP

    # Invoke-Discovery types -Credential as a hashtable, so accept the wrapped forms too.
    $credential = $null
    if ($ctx.Credential -is [System.Management.Automation.PSCredential]) {
        $credential = $ctx.Credential
    }
    elseif ($ctx.Credential -and $ctx.Credential.PSCredential -is [System.Management.Automation.PSCredential]) {
        $credential = $ctx.Credential.PSCredential
    }
    elseif ($ctx.Credential -and $ctx.Credential.Username -and $ctx.Credential.Password) {
        $secPwd = ConvertTo-SecureString "$($ctx.Credential.Password)" -AsPlainText -Force
        $credential = New-Object System.Management.Automation.PSCredential($ctx.Credential.Username, $secPwd)
    }

    if (-not $credential) {
        Write-Warning "Redfish: no usable credential supplied for $targetAddress."
        return $items
    }

    $protocol = if ($ctx.Protocol) { $ctx.Protocol } else { 'https' }
    $port = if ($ctx.Port) { [int]$ctx.Port } else { 443 }

    # Deep walk is the default; Options.NoDeepWalk trades component coverage for speed.
    $invSplat = @{
        TargetAddress = $targetAddress
        Credential    = $credential
        Protocol      = $protocol
        Port          = $port
    }
    if ($ctx.Options -and $ctx.Options['NoDeepWalk']) { $invSplat['NoDeepWalk'] = $true }
    if ($ctx.Options -and $ctx.Options['WalkMaxResources']) { $invSplat['WalkMaxResources'] = [int]$ctx.Options['WalkMaxResources'] }
    if ($ctx.Options -and $ctx.Options['RequireComplete']) { $invSplat['RequireComplete'] = $true }

    $inventory = Get-RedfishInventory @invSplat
    $ignoreCert = if ($ctx.IgnoreCertErrors -eq $false) { '0' } else { '1' }

    # Poll-time URLs are templated on the device address so one monitor serves every
    # BMC of a model. Auth comes from the device's REST API credential, which is why
    # there is no CustomHeader and UseAnonymousAccess is off.
    $defaultPort = if ($protocol -eq 'https') { 443 } else { 80 }
    $portSuffix = if ($port -eq $defaultPort) { '' } else { ":$port" }
    $urlBase = "${protocol}://$script:RedfishAddressToken$portSuffix"
    $activeBase = @{
        RestApiMethod                 = 'GET'
        RestApiTimeoutMs              = 30000
        RestApiIgnoreCertErrors       = $ignoreCert
        RestApiUseAnonymous           = '0'
        RestApiCustomHeader           = ''
        RestApiDownIfResponseCodeIsIn = '[400,401,403,404,500,502,503]'
    }
    $perfBase = @{
        RestApiHttpMethod         = 'GET'
        RestApiHttpTimeoutMs      = 30000
        RestApiIgnoreCertErrors   = $ignoreCert
        RestApiUseAnonymousAccess = '0'
        RestApiCustomHeader       = ''
    }

    $firstSystem = @($inventory.Systems) | Select-Object -First 1
    $firstChassis = @($inventory.Chassis) | Select-Object -First 1
    $firstManager = @($inventory.Managers) | Select-Object -First 1

    $model = [string](Get-RedfishValue -InputObject $firstSystem -Names @('Model') -Default '')
    $serial = [string](Get-RedfishValue -InputObject $firstSystem -Names @('SerialNumber') -Default '')
    $label = if ($model) { $model } else { $targetAddress }
    if ($portSuffix) { $label = "$label (port $port)" }

    $baseAttrs = @{
        'DiscoveryHelper.Redfish' = 'true'
        'Redfish.Version'         = $inventory.RedfishVersion
        'Redfish.Vendor'          = [string]$inventory.Vendor
        'Redfish.Model'           = $model
        'Redfish.SerialNumber'    = $serial
    }

    function Add-Attr {
        param([hashtable]$Target, [string]$Key, $Value)
        $text = [string]$Value
        if ($text) { $Target[$Key] = $text }
    }

    Add-Attr $baseAttrs 'Redfish.BiosVersion'      (Get-RedfishValue -InputObject $firstSystem -Names @('BiosVersion') -Default '')
    Add-Attr $baseAttrs 'Redfish.SKU'              (Get-RedfishValue -InputObject $firstSystem -Names @('SKU') -Default '')
    Add-Attr $baseAttrs 'Redfish.UUID'             (Get-RedfishValue -InputObject $firstSystem -Names @('UUID') -Default '')
    Add-Attr $baseAttrs 'Redfish.AssetTag'         (Get-RedfishValue -InputObject $firstSystem -Names @('AssetTag') -Default '')
    Add-Attr $baseAttrs 'Redfish.PowerState'       (Get-RedfishValue -InputObject $firstSystem -Names @('PowerState') -Default '')
    Add-Attr $baseAttrs 'Redfish.SystemHealth'     (Get-RedfishHealth -Status $firstSystem.Status)
    Add-Attr $baseAttrs 'Redfish.Manufacturer'     (Get-RedfishValue -InputObject $firstChassis -Names @('Manufacturer') -Default '')
    Add-Attr $baseAttrs 'Redfish.ChassisType'      (Get-RedfishValue -InputObject $firstChassis -Names @('ChassisType') -Default '')
    Add-Attr $baseAttrs 'Redfish.ManagerFirmware'  (Get-RedfishValue -InputObject $firstManager -Names @('FirmwareVersion') -Default '')
    Add-Attr $baseAttrs 'Redfish.ManagerType'      (Get-RedfishValue -InputObject $firstManager -Names @('ManagerType') -Default '')

    $facts = $inventory.Facts
    if ($facts) {
        Add-Attr $baseAttrs 'Redfish.ManagerHostName' $facts.ManagerHostName
        Add-Attr $baseAttrs 'Redfish.ManagerFQDN'     $facts.ManagerFqdn
        Add-Attr $baseAttrs 'Redfish.ManagerMAC'      $facts.ManagerMac
        Add-Attr $baseAttrs 'Redfish.DimmCount'       $facts.MemoryCount
        Add-Attr $baseAttrs 'Redfish.NicCount'        $facts.EthernetCount
        Add-Attr $baseAttrs 'Redfish.DriveCount'      $facts.DriveCount
        Add-Attr $baseAttrs 'Redfish.VolumeCount'     $facts.VolumeCount

        $procs = @($facts.Processors)
        if ($procs.Count -gt 0) {
            Add-Attr $baseAttrs 'Redfish.CpuCount'   $procs.Count
            Add-Attr $baseAttrs 'Redfish.CpuModel'   $procs[0].Model
            Add-Attr $baseAttrs 'Redfish.CpuCores'   $procs[0].Cores
            Add-Attr $baseAttrs 'Redfish.CpuThreads' $procs[0].Threads
        }
        $ctrls = @($facts.StorageControllers)
        if ($ctrls.Count -gt 0) {
            Add-Attr $baseAttrs 'Redfish.StorageController'         $ctrls[0].Model
            Add-Attr $baseAttrs 'Redfish.StorageControllerFirmware' $ctrls[0].Firmware
            Add-Attr $baseAttrs 'Redfish.StorageControllerCount'    $ctrls.Count
        }

        if ([int]$facts.WalkResourceCount -gt 0) {
            Add-Attr $baseAttrs 'Redfish.WalkResourceCount' $facts.WalkResourceCount
            $unhealthy = @($facts.Unhealthy)
            Add-Attr $baseAttrs 'Redfish.UnhealthyCount' $unhealthy.Count
            if ($unhealthy.Count -gt 0) {
                # WUG attribute values are length-limited, so the list is capped.
                $summary = ($unhealthy | Select-Object -First 10) -join '; '
                if ($summary.Length -gt 400) { $summary = $summary.Substring(0, 400) }
                Add-Attr $baseAttrs 'Redfish.Unhealthy' $summary
            }
        }
    }

    Add-Attr $baseAttrs 'Redfish.MemoryGiB' (Get-RedfishValue -InputObject $firstSystem.MemorySummary -Names @('TotalSystemMemoryGiB') -Default '')

    # ---- System-level health and state -------------------------------------
    # Discovery reads the live BMC address; the emitted monitors use the token instead.
    $baseUri = $inventory.BaseUri

    foreach ($system in @($inventory.Systems)) {
        $systemId = [string](Get-RedfishValue -InputObject $system -Names @('Id') -Default '1')
        $systemPath = [string](Get-RedfishValue -InputObject $system -Names @('@odata.id') -Default "/redfish/v1/Systems/$systemId/")
        $systemUrl = "$urlBase$systemPath"

        $sysChecks = @(
            @{ Suffix = 'System Health'; Path = "['Status']['Health']"; Expect = 'OK'; Key = 'health'; Tag = 'health' }
            @{ Suffix = 'Power State'; Path = "['PowerState']"; Expect = 'On'; Key = 'powerstate'; Tag = 'power' }
        )
        # Processor and memory roll-ups live on the system document, so aggregate CPU and
        # DIMM health costs no extra request and needs no per-instance addressing.
        if ($system.PSObject.Properties['Processors'] -and $system.Processors.Status) {
            $sysChecks += @{ Suffix = 'CPU Health'; Path = "['Processors']['Status']['HealthRollUp']"; Expect = 'OK'; Key = 'cpu'; Tag = 'cpu' }
        }
        if ($system.PSObject.Properties['Memory'] -and $system.Memory.Status) {
            $sysChecks += @{ Suffix = 'Memory Health'; Path = "['Memory']['Status']['HealthRollUp']"; Expect = 'OK'; Key = 'memory'; Tag = 'memory' }
        }

        foreach ($chk in $sysChecks) {
            $aParams = $activeBase.Clone()
            $aParams['RestApiUrl'] = $systemUrl
            $aParams['RestApiComparisonList'] = New-RedfishDownIfNot -JsonPath $chk.Path -Expected $chk.Expect
            $items += New-DiscoveredItem `
                -Name "Redfish - $label $($chk.Suffix)" `
                -ItemType 'ActiveMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams $aParams `
                -UniqueKey "Redfish:${targetAddress}:system:${systemId}:$($chk.Key)" `
                -Attributes $baseAttrs `
                -Tags @('redfish', 'hardware', $chk.Tag)
        }
    }

    # ---- Manager (BMC) -----------------------------------------------------
    # A Manager reports State but no Health, so this checks the BMC is enabled.
    if ($firstManager) {
        $mgrPath = [string](Get-RedfishValue -InputObject $firstManager -Names @('@odata.id') -Default '/redfish/v1/Managers/1/')
        $aParams = $activeBase.Clone()
        $aParams['RestApiUrl'] = "$urlBase$mgrPath"
        $aParams['RestApiComparisonList'] = New-RedfishDownIfNot -JsonPath "['Status']['State']" -Expected 'Enabled'
        $items += New-DiscoveredItem `
            -Name "Redfish - $label BMC State" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams $aParams `
            -UniqueKey "Redfish:${targetAddress}:manager:state" `
            -Attributes $baseAttrs `
            -Tags @('redfish', 'bmc')
    }

    # ---- Storage: one health monitor per physical drive ---------------------
    $drivePaths = @()
    if ($inventory.Walk -and @($inventory.Walk).Count -gt 0) {
        $drivePaths = @(Select-RedfishWalkType -Walk $inventory.Walk -TypeNames $inventory.VendorProfile.DriveType |
                ForEach-Object { $_.Path })
    }
    elseif ($firstSystem) {
        # Shallow mode has no walk to mine, so the drive collections are read directly.
        $sysPathForDisks = [string](Get-RedfishValue -InputObject $firstSystem -Names @('@odata.id') -Default '/redfish/v1/Systems/1/')
        $sysPathForDisks = $sysPathForDisks.TrimEnd('/')
        foreach ($ctrl in @(Get-RedfishMembers -BaseUri $baseUri -AuthHeader $inventory.AuthHeader -Path "$sysPathForDisks/SmartStorage/ArrayControllers/")) {
            $cPath = [string](Get-RedfishValue -InputObject $ctrl -Names @('@odata.id') -Default '')
            if (-not $cPath) { continue }
            foreach ($d in @(Get-RedfishMembers -BaseUri $baseUri -AuthHeader $inventory.AuthHeader -Path "$($cPath.TrimEnd('/'))/DiskDrives/" -IdsOnly)) {
                $dPath = [string](Get-RedfishValue -InputObject $d -Names @('@odata.id') -Default '')
                if ($dPath) { $drivePaths += $dPath }
            }
        }
        if ($drivePaths.Count -eq 0) {
            foreach ($st in @(Get-RedfishMembers -BaseUri $baseUri -AuthHeader $inventory.AuthHeader -Path "$sysPathForDisks/Storage/")) {
                foreach ($d in @($st.Drives)) {
                    $dPath = [string](Get-RedfishValue -InputObject $d -Names @('@odata.id') -Default '')
                    if ($dPath) { $drivePaths += $dPath }
                }
            }
        }
    }
    $diskIndex = 0
    foreach ($dp in $drivePaths) {
        if ($diskIndex -ge $script:RedfishMaxDisks) { break }
        $aParams = $activeBase.Clone()
        $aParams['RestApiUrl'] = "$urlBase$dp"
        $aParams['RestApiComparisonList'] = New-RedfishDownIfNot -JsonPath "['Status']['Health']" -Expected 'OK'
        $items += New-DiscoveredItem `
            -Name "Redfish - $label Disk $diskIndex Health" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams $aParams `
            -UniqueKey "Redfish:${targetAddress}:disk:${diskIndex}:health" `
            -Attributes $baseAttrs `
            -Tags @('redfish', 'storage', 'disk')
        $diskIndex++
    }

    # ---- Chassis: health, power supplies, power draw, temperatures, fans ----
    foreach ($chassis in @($inventory.Chassis)) {
        $chassisId = [string](Get-RedfishValue -InputObject $chassis -Names @('Id') -Default '1')
        $chassisPath = [string](Get-RedfishValue -InputObject $chassis -Names @('@odata.id') -Default "/redfish/v1/Chassis/$chassisId/")

        $aParams = $activeBase.Clone()
        $aParams['RestApiUrl'] = "$urlBase$chassisPath"
        $aParams['RestApiComparisonList'] = New-RedfishDownIfNot -JsonPath "['Status']['Health']" -Expected 'OK'
        $items += New-DiscoveredItem `
            -Name "Redfish - $label Chassis Health" `
            -ItemType 'ActiveMonitor' `
            -MonitorType 'RestApi' `
            -MonitorParams $aParams `
            -UniqueKey "Redfish:${targetAddress}:chassis:${chassisId}:health" `
            -Attributes $baseAttrs `
            -Tags @('redfish', 'chassis')

        $powerPath = Get-RedfishValue -InputObject $chassis.Power -Names @('@odata.id') -Default "$chassisPath/Power/"
        $thermalPath = Get-RedfishValue -InputObject $chassis.Thermal -Names @('@odata.id') -Default "$chassisPath/Thermal/"
        $powerUrl = "$urlBase$powerPath"
        $thermalUrl = "$urlBase$thermalPath"

        $power = $null
        try { $power = Invoke-RedfishRequest -BaseUri $baseUri -Path $powerPath -AuthHeader $inventory.AuthHeader }
        catch { Write-Warning "Redfish: could not read power for chassis ${chassisId}: $($_.Exception.Message)" }

        if ($power) {
            # iLO 4 reports consumption at the top level; newer boards nest it in PowerControl.
            $hasTopLevel = $null -ne (Get-RedfishValue -InputObject $power -Names @('PowerConsumedWatts') -Default $null)
            $consumedPath = if ($hasTopLevel) { '$.PowerConsumedWatts' } else { '$.PowerControl[0].PowerConsumedWatts' }

            $pParams = $perfBase.Clone()
            $pParams['RestApiUrl'] = $powerUrl
            $pParams['RestApiJsonPath'] = $consumedPath
            $items += New-DiscoveredItem `
                -Name "Redfish - $label Power Consumed (W)" `
                -ItemType 'PerformanceMonitor' `
                -MonitorType 'RestApi' `
                -MonitorParams $pParams `
                -UniqueKey "Redfish:${targetAddress}:chassis:${chassisId}:power:consumed" `
                -Attributes $baseAttrs `
                -Tags @('redfish', 'power')

            foreach ($metric in @(
                    @{ Suffix = 'Power Capacity (W)'; Probe = @('PowerCapacityWatts'); Path = '$.PowerCapacityWatts'; Key = 'capacity' }
                    @{ Suffix = 'Power Average (W)'; Probe = @('PowerMetrics', 'AverageConsumedWatts'); Path = '$.PowerMetrics.AverageConsumedWatts'; Key = 'average' }
                    @{ Suffix = 'Power Peak (W)'; Probe = @('PowerMetrics', 'MaxConsumedWatts'); Path = '$.PowerMetrics.MaxConsumedWatts'; Key = 'peak' }
                )) {
                $probe = $power
                foreach ($seg in $metric.Probe) {
                    if ($null -eq $probe) { break }
                    $probe = $probe.$seg
                }
                if ($null -eq $probe) { continue }

                $pParams = $perfBase.Clone()
                $pParams['RestApiUrl'] = $powerUrl
                $pParams['RestApiJsonPath'] = $metric.Path
                $items += New-DiscoveredItem `
                    -Name "Redfish - $label $($metric.Suffix)" `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams $pParams `
                    -UniqueKey "Redfish:${targetAddress}:chassis:${chassisId}:power:$($metric.Key)" `
                    -Attributes $baseAttrs `
                    -Tags @('redfish', 'power')
            }

            # Power supplies carry no @odata.id, so they are addressed by array index.
            $psus = @($power.PowerSupplies)
            for ($p = 0; $p -lt $psus.Count; $p++) {
                if ($p -ge $script:RedfishMaxPsus) { break }
                if (-not $psus[$p].Status) { continue }
                $aParams = $activeBase.Clone()
                $aParams['RestApiUrl'] = $powerUrl
                $aParams['RestApiComparisonList'] = New-RedfishDownIfNot -JsonPath "['PowerSupplies'][$p]['Status']['Health']" -Expected 'OK'
                $items += New-DiscoveredItem `
                    -Name "Redfish - $label PSU $($p + 1) Health" `
                    -ItemType 'ActiveMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams $aParams `
                    -UniqueKey "Redfish:${targetAddress}:chassis:${chassisId}:psu:${p}:health" `
                    -Attributes $baseAttrs `
                    -Tags @('redfish', 'power', 'psu')
            }
        }

        $thermal = $null
        try { $thermal = Invoke-RedfishRequest -BaseUri $baseUri -Path $thermalPath -AuthHeader $inventory.AuthHeader }
        catch { Write-Warning "Redfish: could not read thermal for chassis ${chassisId}: $($_.Exception.Message)" }

        if ($thermal) {
            # Sensors reporting zero are absent, not cold.
            $allTemps = @($thermal.Temperatures) | Where-Object {
                $reading = Get-RedfishValue -InputObject $_ -Names @('ReadingCelsius', 'CurrentReading') -Default 0
                [double]$reading -gt 0
            }
            $rankedTemps = @($allTemps | Sort-Object -Property @{
                    Expression = {
                        $crit = [double](Get-RedfishValue -InputObject $_ -Names @('UpperThresholdCritical') -Default 0)
                        if ($crit -gt 0) { 0 } else { 1 }
                    }
                }, @{ Expression = { [string](Get-RedfishValue -InputObject $_ -Names @('Name') -Default '') } })

            $emitted = 0
            foreach ($temp in $rankedTemps) {
                if ($emitted -ge $script:RedfishMaxTempSensors) { break }
                $tempIndex = [array]::IndexOf(@($thermal.Temperatures), $temp)
                $sensorName = [string](Get-RedfishValue -InputObject $temp -Names @('Name') -Default "Sensor $tempIndex")
                $readingField = if ($temp.PSObject.Properties['ReadingCelsius']) { 'ReadingCelsius' } else { 'CurrentReading' }

                $pParams = $perfBase.Clone()
                $pParams['RestApiUrl'] = $thermalUrl
                $pParams['RestApiJsonPath'] = "`$.Temperatures[$tempIndex].$readingField"
                $items += New-DiscoveredItem `
                    -Name "Redfish - $label Temp $sensorName" `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams $pParams `
                    -UniqueKey "Redfish:${targetAddress}:chassis:${chassisId}:temp:${tempIndex}" `
                    -Attributes $baseAttrs `
                    -Tags @('redfish', 'thermal')

                if ($temp.Status) {
                    $aParams = $activeBase.Clone()
                    $aParams['RestApiUrl'] = $thermalUrl
                    $aParams['RestApiComparisonList'] = New-RedfishDownIfNot -JsonPath "['Temperatures'][$tempIndex]['Status']['Health']" -Expected 'OK'
                    $items += New-DiscoveredItem `
                        -Name "Redfish - $label Temp $sensorName Health" `
                        -ItemType 'ActiveMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams $aParams `
                        -UniqueKey "Redfish:${targetAddress}:chassis:${chassisId}:temp:${tempIndex}:health" `
                        -Attributes $baseAttrs `
                        -Tags @('redfish', 'thermal')
                }
                $emitted++
            }

            $fanEmitted = 0
            $fans = @($thermal.Fans)
            for ($i = 0; $i -lt $fans.Count; $i++) {
                if ($fanEmitted -ge $script:RedfishMaxFans) { break }
                $fan = $fans[$i]
                # iLO 4 uses FanName/CurrentReading; current schema uses Name/Reading.
                $fanName = [string](Get-RedfishValue -InputObject $fan -Names @('FanName', 'Name') -Default "Fan $($i + 1)")
                $readingField = if ($fan.PSObject.Properties['Reading']) { 'Reading' } else { 'CurrentReading' }
                $reading = Get-RedfishValue -InputObject $fan -Names @('Reading', 'CurrentReading') -Default $null
                if ($null -eq $reading) { continue }

                $pParams = $perfBase.Clone()
                $pParams['RestApiUrl'] = $thermalUrl
                $pParams['RestApiJsonPath'] = "`$.Fans[$i].$readingField"
                $items += New-DiscoveredItem `
                    -Name "Redfish - $label $fanName" `
                    -ItemType 'PerformanceMonitor' `
                    -MonitorType 'RestApi' `
                    -MonitorParams $pParams `
                    -UniqueKey "Redfish:${targetAddress}:chassis:${chassisId}:fan:${i}" `
                    -Attributes $baseAttrs `
                    -Tags @('redfish', 'thermal', 'fan')

                if ($fan.Status) {
                    $aParams = $activeBase.Clone()
                    $aParams['RestApiUrl'] = $thermalUrl
                    $aParams['RestApiComparisonList'] = New-RedfishDownIfNot -JsonPath "['Fans'][$i]['Status']['Health']" -Expected 'OK'
                    $items += New-DiscoveredItem `
                        -Name "Redfish - $label $fanName Health" `
                        -ItemType 'ActiveMonitor' `
                        -MonitorType 'RestApi' `
                        -MonitorParams $aParams `
                        -UniqueKey "Redfish:${targetAddress}:chassis:${chassisId}:fan:${i}:health" `
                        -Attributes $baseAttrs `
                        -Tags @('redfish', 'thermal', 'fan')
                }
                $fanEmitted++
            }
        }
    }

    return $items
}

# ---- END OF SCRIPT (do not remove this line or the closing braces above)

# SIG # Begin signature block
# MIImiAYJKoZIhvcNAQcCoIImeTCCJnUCAQExDzANBglghkgBZQMEAgEFADB5Bgor
# BgEEAYI3AgEEoGswaTA0BgorBgEEAYI3AgEeMCYCAwEAAAQQH8w7YFlLCE63JNLG
# KX7zUQIBAAIBAAIBAAIBAAIBADAxMA0GCWCGSAFlAwQCAQUABCAZFHpkakry3yNQ
# 20yJbFqwhRhJu+EyVtbNTCWClHe8A6CCH5owggWNMIIEdaADAgECAhAOmxiO+dAt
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
# MBwGCisGAQQBgjcCAQsxDjAMBgorBgEEAYI3AgEVMC8GCSqGSIb3DQEJBDEiBCBQ
# /jA7KQdeI/kWNin59C9EI+HZUt5ky1uv4UUff6gAsDANBgkqhkiG9w0BAQEFAASC
# AgCMke6zCQ+D7C5ze3EMqcuRUi+ZlivfDNq5RF5aLZigN+JbHciwZEo9k9u408wx
# sY2DB+qrJPC7yYjW4bVtjV8YEaAOhb95mqto8y/bT04BISrML9lk9OrRKmgBb2lU
# 0mtloGOiLj8JlvHXl1al6/3+ZL1Od4g5er7cYvzNMW2urf1GC1lg4goNKWx8IeZT
# zoYwIydhwa0KQB+uHtRfBMLsvgtISCkZbi66xdcxRFCwr6KUg/oqr54n09NrOmGX
# P4FruR7MVW6e7LgBEbHZZZYMy1roDxq4BibbIrYCuUtSGg4IrBLK4NJ2Be2KZn2x
# 5d/Bm5YjbxhD24xvzSImeq7/NfWOrH1yN2HqATxti63mDK622UJOfcfPW8ZrNMR6
# eyTtsBRKvMDj6P2jXKdILLliZTWNdYGx+bjR/cQiLFkbhFKwcU39k/nLsidnoV8m
# Svg3DdwIrDvdIkEHSdPjEFtdKE8bccg2ZxWcgGGBep7xGKjNQzyhWLbNqHDpJ63m
# UNJNZz9iiyoGDvn3B4FKq6hWpDFA0U1xLQ5QPMDHjJIz3rZeYcvCn4CHai2Q5iGo
# XuPbSIfo2FZUPpj4hSf2MeGcFiXPzN/24YW93IAxXXKFfqzV/CxIWjTEyyEKF/ta
# YHl9cW25LbW515Y2SXM08OqtGqHqt88BtUzBHegzZeXgFqGCAyYwggMiBgkqhkiG
# 9w0BCQYxggMTMIIDDwIBATB9MGkxCzAJBgNVBAYTAlVTMRcwFQYDVQQKEw5EaWdp
# Q2VydCwgSW5jLjFBMD8GA1UEAxM4RGlnaUNlcnQgVHJ1c3RlZCBHNCBUaW1lU3Rh
# bXBpbmcgUlNBNDA5NiBTSEEyNTYgMjAyNSBDQTECEAhP3DNPfkVO28MPj/mSGDUw
# DQYJYIZIAWUDBAIBBQCgaTAYBgkqhkiG9w0BCQMxCwYJKoZIhvcNAQcBMBwGCSqG
# SIb3DQEJBTEPFw0yNjEyMjIxNDQyMTVaMC8GCSqGSIb3DQEJBDEiBCC7dara+S/y
# UKUCNmT6+GBDBLk8I5fLxK/sy2QdMWyrQzANBgkqhkiG9w0BAQEFAASCAgCrroEj
# 22cRLNw0SOr9HRA3YAN+bTZma1w5ms5QV+0v84NmRYNjpYYR8I6JaznFzMxZqeu3
# dpeiw2G6p7zW+HhgsCdEiqNTrGrKYexqufRUGLvSGCaGyRFxfuIrtnAUtCPgUy2+
# swXdZhTuK6pkM8ikg6mfFcp6fruwrVDk6u5RO8kgP5WxQEyhgP5bB8XW3wsotjj4
# T91dRCg2TZXQfCl1/V8SQEmt+li7LtdnQzJfA4zE4Sv4WpYXP6a5n69/iqJmBaYS
# 4wlfGkF6v1sbVQXelGMQVl2iBrwcW5K53Vgftqs2HGcnoqFRMFHBc8iU5Q3vYCJw
# Hanww0lEFZKnpxBmPvzrkmSkkgd3TtiswTTPlf9cwaJachBhG5f82fS0qznNmbEP
# FdkaD8bERfSHE8Ustm13+u3lfbxlMOQ7OdAzgoyJnsD5oFwi9MLZsK3RBsicwsnv
# Ryq63rQ55Sy6ofLmvKv4uqoONXqFEtDvegY0qXvzBSVMZkLKt4H5uhN683DpiP7J
# jZbKr/0YB2adxFWHz3YcSdrBD8dqQ8YgPGCMoXwGTvTsdb/8na9uiL7NcQ0MX8fL
# sb6RmxTEtI8ReMy31oLhadyvfeuedqg2Mk1hA0fe4FOI3DUxoSCM/YEbC/6LPWHP
# BZCb4ysXJrO0RoCCDDVr+spSd4KtpcpJTqeo/Q==
# SIG # End signature block
