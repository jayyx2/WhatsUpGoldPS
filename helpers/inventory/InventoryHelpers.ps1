#requires -Version 5.1

function ConvertFrom-WUGSnmpInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$SystemRows,
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$EntityRows
    )

    $systemOids = @{
        '1.3.6.1.2.1.1.1.0' = 'Description'
        '1.3.6.1.2.1.1.2.0' = 'ObjectId'
        '1.3.6.1.2.1.1.5.0' = 'Name'
    }
    $entityColumns = @{
        '2' = 'Description'; '4' = 'Parent'; '5' = 'Class'; '6' = 'Name'
        '7' = 'HardwareRevision'; '8' = 'FirmwareVersion'; '9' = 'SoftwareVersion'
        '10' = 'SerialNumber'; '11' = 'Manufacturer'; '13' = 'Model'
    }
    $system = @{}
    foreach ($row in $SystemRows) {
        $oid = ([string]$row.OID).TrimStart('.')
        if ($systemOids.ContainsKey($oid) -and $row.Type -notin @('NoSuchObject', 'NoSuchInstance', 'EndOfMibView')) {
            $name = $systemOids[$oid]
            if ($system.ContainsKey($name)) { throw "Duplicate SNMP system value: $oid" }
            $system[$name] = [string]$row.Value
        }
    }

    $entities = @{}
    foreach ($row in $EntityRows) {
        $oid = ([string]$row.OID).TrimStart('.')
        if ($oid -notmatch '^1\.3\.6\.1\.2\.1\.47\.1\.1\.1\.1\.(\d+)\.([1-9]\d*)$') { continue }
        $column = $Matches[1]
        $index = $Matches[2]
        if (-not $entityColumns.ContainsKey($column) -or $row.Type -in @('NoSuchObject', 'NoSuchInstance', 'EndOfMibView')) { continue }
        if (-not $entities.ContainsKey($index)) { $entities[$index] = @{ Index = $index } }
        $name = $entityColumns[$column]
        if ($entities[$index].ContainsKey($name)) { throw "Duplicate ENTITY-MIB value: $oid" }
        $entities[$index][$name] = [string]$row.Value
    }

    $components = @($entities.Keys | Sort-Object { [decimal]$_ } | ForEach-Object { [pscustomobject]$entities[$_] })
    $chassis = @($components | Where-Object { $_.PSObject.Properties['Class'] -and $_.Class -eq '3' })
    $primary = if ($chassis.Count -eq 1) { $chassis[0] } else { $null }
    $identityStatus = if ($chassis.Count -eq 1) { 'Identified' } elseif ($chassis.Count -gt 1) { 'Ambiguous' } else { 'Unavailable' }
    $identity = @{}
    foreach ($name in @('Manufacturer', 'Model', 'SerialNumber', 'FirmwareVersion', 'HardwareRevision', 'SoftwareVersion')) {
        $identity[$name] = if ($primary -and $primary.PSObject.Properties[$name]) { $primary.$name } else { $null }
    }

    [pscustomobject][ordered]@{
        System = [pscustomobject]$system
        ChassisIdentityStatus = $identityStatus
        Manufacturer = $identity.Manufacturer
        Model = $identity.Model
        SerialNumber = $identity.SerialNumber
        FirmwareVersion = $identity.FirmwareVersion
        HardwareRevision = $identity.HardwareRevision
        SoftwareVersion = $identity.SoftwareVersion
        Components = $components
    }
}

function Get-WUGSnmpInventory {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Target,
        [Parameter(Mandatory)][hashtable]$Credential,
        [ValidateRange(1, 65535)][int]$Port = 161,
        [ValidateRange(500, 60000)][int]$Timeout = 3000
    )

    if (-not (Get-Command Invoke-InterfaceGroupSnmpWalk -ErrorAction SilentlyContinue)) {
        . (Join-Path $PSScriptRoot '..\interfaces\InterfaceGroupSnmpHelpers.ps1')
        Initialize-InterfaceGroupSnmp
    }

    $results = [ordered]@{}
    foreach ($item in @(
        @{ Name = 'System'; Oid = '1.3.6.1.2.1.1' },
        @{ Name = 'Entity'; Oid = '1.3.6.1.2.1.47.1.1.1.1' }
    )) {
        try {
            $rows = @(Invoke-InterfaceGroupSnmpWalk -Target $Target -Oid $item.Oid -Credential $Credential -Port $Port -Timeout $Timeout -ErrorAction Stop)
            $usable = @($rows | Where-Object { $_.Type -notin @('NoSuchObject', 'NoSuchInstance', 'EndOfMibView') })
            $results[$item.Name] = [pscustomobject]@{
                Status = if ($usable.Count -gt 0) { 'Collected' } else { 'Unavailable' }
                Rows = $rows
                Error = $null
            }
        }
        catch {
            $results[$item.Name] = [pscustomobject]@{ Status = 'Failed'; Rows = @(); Error = $_.Exception.Message }
        }
    }

    $normalized = ConvertFrom-WUGSnmpInventory -SystemRows @($results.System.Rows) -EntityRows @($results.Entity.Rows)
    $statuses = @($results.System.Status, $results.Entity.Status)
    $status = if ($statuses -notcontains 'Collected') {
        if ($statuses -contains 'Failed') { 'Failed' } else { 'Unavailable' }
    } elseif ($statuses -contains 'Failed' -or $statuses -contains 'Unavailable') { 'Partial' } else { 'Collected' }
    $timestamp = [datetime]::UtcNow.ToString('o')

    [pscustomobject][ordered]@{
        Target = $Target
        CollectionTimestampUtc = $timestamp
        CollectionStatus = $status
        Raw = [pscustomobject]$results
        Normalized = $normalized
        NativeInventory = $null
        Synchronization = @()
    }
}

function Get-WUGInventoryPropertyValue {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$InputObject,
        [Parameter(Mandatory)][string]$Name
    )
    $property = $InputObject.PSObject.Properties[$Name]
    if ($property) { return $property.Value }
    return $null
}

function Test-WUGInventoryAddressInSubnet {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$IPAddress,
        [Parameter(Mandatory)][string]$Subnet
    )

    if ($Subnet -notmatch '^([^/]+)/(\d{1,2})$') { throw "Invalid IPv4 CIDR subnet: $Subnet" }
    $networkText = $Matches[1]
    $prefix = [int]$Matches[2]
    if ($prefix -lt 0 -or $prefix -gt 32) { throw "Invalid IPv4 CIDR prefix: $Subnet" }
    $address = $null
    $network = $null
    if (-not [System.Net.IPAddress]::TryParse($IPAddress, [ref]$address) -or
        -not [System.Net.IPAddress]::TryParse($networkText, [ref]$network) -or
        $address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork -or
        $network.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "Invalid IPv4 address or subnet: $IPAddress / $Subnet"
    }

    $addressBytes = $address.GetAddressBytes()
    $networkBytes = $network.GetAddressBytes()
    [uint64]$addressNumber = 0
    [uint64]$networkNumber = 0
    for ($i = 0; $i -lt 4; $i++) {
        $addressNumber = ($addressNumber * 256) + $addressBytes[$i]
        $networkNumber = ($networkNumber * 256) + $networkBytes[$i]
    }
    [uint64]$blockSize = [Math]::Pow(2, 32 - $prefix)
    [uint64]$networkStart = [Math]::Floor($networkNumber / $blockSize) * $blockSize
    return ([Math]::Floor($addressNumber / $blockSize) * $blockSize) -eq $networkStart
}

function New-WUGInventoryRecord {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)]$Device,
        [Parameter(Mandatory)]$Collection,
        [string[]]$DeviceGroups = @(),
        [ValidateSet('OT', 'IT', 'Unclassified')][string]$Classification = 'Unclassified',
        [string]$ManagementProtocol = 'SNMP'
    )

    $facts = $Collection.Normalized
    $raw = $Collection.Raw
    $deviceName = Get-WUGInventoryPropertyValue -InputObject $Device -Name 'name'
    if (-not $deviceName) { $deviceName = Get-WUGInventoryPropertyValue -InputObject $Device -Name 'displayName' }
    $address = Get-WUGInventoryPropertyValue -InputObject $Device -Name 'networkAddress'
    $systemDescriptionValue = Get-WUGInventoryPropertyValue -InputObject $facts.System -Name 'Description'
    $systemDescription = if ($systemDescriptionValue) { [string]$systemDescriptionValue } else { '' }
    $success = $Collection.CollectionStatus -in @('Collected', 'Partial')
    $firmware = if ($success -and $facts.FirmwareVersion) { [string]$facts.FirmwareVersion } else { $null }

    [pscustomobject][ordered]@{
        DeviceId = Get-WUGInventoryPropertyValue -InputObject $Device -Name 'id'
        DeviceName = if ($deviceName) { [string]$deviceName } else { [string]$Collection.Target }
        IPAddress = if ($address) { [string]$address } else { [string]$Collection.Target }
        Manufacturer = $facts.Manufacturer
        ProductFamily = $null
        Model = $facts.Model
        FirmwareVersion = $firmware
        SerialNumber = $facts.SerialNumber
        HardwareRevision = $facts.HardwareRevision
        OperatingSystem = if (Get-WUGInventoryPropertyValue -InputObject $Device -Name 'os') { [string](Get-WUGInventoryPropertyValue -InputObject $Device -Name 'os') } else { $systemDescription }
        DeviceType = Get-WUGInventoryPropertyValue -InputObject $Device -Name 'deviceType'
        DeviceGroup = (@($DeviceGroups | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique) -join ', ')
        CollectedAt = [string]$Collection.CollectionTimestampUtc
        LastSuccessfulCollectionAt = if ($success) { [string]$Collection.CollectionTimestampUtc } else { $null }
        CollectionStatus = [string]$Collection.CollectionStatus
        SystemCollectionStatus = [string]$raw.System.Status
        EntityCollectionStatus = [string]$raw.Entity.Status
        SystemCollectionError = $raw.System.Error
        EntityCollectionError = $raw.Entity.Error
        ManagementProtocol = $ManagementProtocol
        Classification = $Classification
        Components = @($facts.Components)
        RawCollectedData = $raw
        NativeInventory = $Collection.NativeInventory
        Synchronization = @($Collection.Synchronization)
    }
}

function Get-WUGInventory {
    [CmdletBinding()]
    param(
        [int[]]$DeviceId,
        [string[]]$Subnet,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$SnmpCredentialName,
        [ValidateSet('V1', 'V2', 'V3')][string]$SnmpVersion = 'V2',
        [ValidateRange(1, 65535)][int]$SnmpPort = 161,
        [ValidateRange(500, 60000)][int]$Timeout = 3000,
        [hashtable]$ClassificationByDeviceId = @{},
        [switch]$SkipGroups,
        [switch]$SkipNativeInventory
    )

    foreach ($commandName in @('Get-WUGDevice')) {
        if (-not (Get-Command -Name $commandName -ErrorAction SilentlyContinue)) {
            throw "$commandName is not available. Import WhatsUpGoldPS and connect to WUG first."
        }
    }
    if ((-not $SkipGroups -and -not (Get-Command Get-WUGDeviceGroupMembership -ErrorAction SilentlyContinue)) -or
        (-not $SkipNativeInventory -and -not (Get-Command Get-WUGDeviceTemplate -ErrorAction SilentlyContinue))) {
        throw 'Required WUG inventory commands are unavailable. Import WhatsUpGoldPS or use the matching skip options.'
    }
    $bearer = Get-Variable -Name WUGBearerHeaders -Scope Global -ErrorAction SilentlyContinue
    $serverUri = Get-Variable -Name WhatsUpServerBaseURI -Scope Global -ErrorAction SilentlyContinue
    if (-not $bearer -or -not $bearer.Value -or -not $serverUri -or -not $serverUri.Value) {
        throw 'WhatsUpGoldPS is not connected. Run Connect-WUGServer before inventory collection.'
    }
    foreach ($classificationEntry in $ClassificationByDeviceId.GetEnumerator()) {
        if ([string]$classificationEntry.Value -notin @('OT', 'IT', 'Unclassified')) {
            throw "Invalid inventory classification for WUG device '$($classificationEntry.Key)': $($classificationEntry.Value)"
        }
    }

    $discoveryPath = Join-Path $PSScriptRoot '..\discovery\DiscoveryHelpers.ps1'
    if (-not (Get-Command Get-DiscoveryCredential -ErrorAction SilentlyContinue)) {
        if (-not (Test-Path -LiteralPath $discoveryPath -PathType Leaf)) { throw "Credential helper not found: $discoveryPath" }
        . $discoveryPath
    }
    $snmpHelpersPath = Join-Path $PSScriptRoot '..\interfaces\InterfaceGroupSnmpHelpers.ps1'
    if (-not (Get-Command ConvertTo-InterfaceGroupSnmpCredential -ErrorAction SilentlyContinue)) {
        if (-not (Test-Path -LiteralPath $snmpHelpersPath -PathType Leaf)) { throw "SNMP credential helper not found: $snmpHelpersPath" }
        . $snmpHelpersPath
    }
    Initialize-DiscoveryVault
    $storedCredential = Get-DiscoveryCredential -Name $SnmpCredentialName -ErrorAction Stop
    if (-not $storedCredential) { throw "SNMP vault credential '$SnmpCredentialName' is unavailable." }
    $snmpCredential = (ConvertTo-InterfaceGroupSnmpCredential -Name $SnmpCredentialName -Version $SnmpVersion -Stored $storedCredential).Parameters
    if (-not (Get-Command Invoke-InterfaceGroupSnmpWalk -ErrorAction SilentlyContinue)) {
        Initialize-InterfaceGroupSnmp
    }

    $devices = if ($DeviceId -and $DeviceId.Count -gt 0) {
        @(Get-WUGDevice -DeviceId $DeviceId -View card -ErrorAction Stop)
    } else {
        @(Get-WUGDevice -View card -ErrorAction Stop)
    }
    if ($Subnet -and $Subnet.Count -gt 0) {
        foreach ($cidr in $Subnet) {
            if ($cidr -notmatch '^([^/]+)/(\d{1,2})$' -or [int]$Matches[2] -gt 32) {
                throw "Invalid IPv4 CIDR subnet: $cidr"
            }
            $null = Test-WUGInventoryAddressInSubnet -IPAddress $Matches[1] -Subnet $cidr
        }
        $devices = @($devices | Where-Object {
            $deviceAddress = Get-WUGInventoryPropertyValue -InputObject $_ -Name 'networkAddress'
            if (-not $deviceAddress) { return $false }
            foreach ($cidr in $Subnet) {
                if (Test-WUGInventoryAddressInSubnet -IPAddress ([string]$deviceAddress) -Subnet $cidr) { return $true }
            }
            return $false
        })
    }

    $records = [System.Collections.Generic.List[object]]::new()
    foreach ($device in $devices) {
        $address = [string](Get-WUGInventoryPropertyValue -InputObject $device -Name 'networkAddress')
        $id = Get-WUGInventoryPropertyValue -InputObject $device -Name 'id'
        $groups = @()
        if (-not $SkipGroups -and $id) {
            try {
                $memberships = @(Get-WUGDeviceGroupMembership -DeviceId ([string]$id) -ErrorAction Stop)
                $groups = @($memberships | ForEach-Object {
                    $groupName = Get-WUGInventoryPropertyValue -InputObject $_ -Name 'displayName'
                    if (-not $groupName) { $groupName = Get-WUGInventoryPropertyValue -InputObject $_ -Name 'name' }
                    if ($groupName) { [string]$groupName }
                } | Select-Object -Unique)
            }
            catch {
                Write-Warning "Could not retrieve group membership for WUG device '$id': $($_.Exception.Message)"
            }
        }

        $collection = if ($address) {
            Get-WUGSnmpInventory -Target $address -Credential $snmpCredential -Port $SnmpPort -Timeout $Timeout
        } else {
            [pscustomobject][ordered]@{
                Target = ''
                CollectionTimestampUtc = [datetime]::UtcNow.ToString('o')
                CollectionStatus = 'Unavailable'
                Raw = [pscustomobject]@{
                    System = [pscustomobject]@{ Status = 'Unavailable'; Rows = @(); Error = 'WUG device has no network address.' }
                    Entity = [pscustomobject]@{ Status = 'Unavailable'; Rows = @(); Error = 'WUG device has no network address.' }
                }
                Normalized = ConvertFrom-WUGSnmpInventory -SystemRows @() -EntityRows @()
                NativeInventory = $null
                Synchronization = @()
            }
        }

        if (-not $SkipNativeInventory -and $id) {
            try {
                $template = @(Get-WUGDeviceTemplate -DeviceId ([int]$id) -Options l2 -ErrorAction Stop) | Select-Object -First 1
                if ($template) { $collection.NativeInventory = Get-WUGInventoryPropertyValue -InputObject $template -Name 'layer2Data' }
            }
            catch {
                Write-Warning "Could not retrieve native inventory for WUG device '$id': $($_.Exception.Message)"
            }
        }
        $classification = 'Unclassified'
        if ($id -and $ClassificationByDeviceId.ContainsKey([string]$id)) {
            $classification = [string]$ClassificationByDeviceId[[string]$id]
        }
        $records.Add((New-WUGInventoryRecord -Device $device -Collection $collection -DeviceGroups $groups -Classification $classification))
        Write-Progress -Activity 'Collecting WUG device inventory' -Status "Processed device $($records.Count) of $($devices.Count)" `
            -PercentComplete ([Math]::Round(($records.Count / [Math]::Max($devices.Count, 1)) * 100))
    }
    Write-Progress -Activity 'Collecting WUG device inventory' -Completed
    return @($records)
}

function Get-WUGInventoryReportData {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Inventory
    )

    $records = @($Inventory)
    $total = $records.Count
    $attributes = @(
        @{ Name = 'Manufacturer'; Label = 'Devices with manufacturer' },
        @{ Name = 'Model'; Label = 'Devices with model' },
        @{ Name = 'FirmwareVersion'; Label = 'Devices with firmware' },
        @{ Name = 'SerialNumber'; Label = 'Devices with serial number' }
    )
    $completeness = foreach ($attribute in $attributes) {
        $count = @($records | Where-Object {
            $value = $_.PSObject.Properties[$attribute.Name]
            $null -ne $value -and -not [string]::IsNullOrWhiteSpace([string]$value.Value)
        }).Count
        [pscustomobject][ordered]@{
            Metric = $attribute.Label
            Count = $count
            ScopeDeviceCount = $total
            Percentage = if ($total -gt 0) { [Math]::Round(($count / $total) * 100, 2) } else { 0 }
        }
    }

    $incomplete = @($records | Where-Object {
        $record = $_
        @($attributes | Where-Object {
            $value = $record.PSObject.Properties[$_.Name]
            $null -eq $value -or [string]::IsNullOrWhiteSpace([string]$value.Value)
        }).Count -gt 0
    }).Count
    $failed = @($records | Where-Object { $_.CollectionStatus -eq 'Failed' }).Count
    $unavailable = @($records | Where-Object { $_.CollectionStatus -eq 'Unavailable' }).Count
    $partial = @($records | Where-Object { $_.CollectionStatus -eq 'Partial' }).Count
    $unsupported = @($records | Where-Object { $_.CollectionStatus -eq 'Unsupported' }).Count

    $firmwareGroups = @($records | Group-Object -Property {
        $manufacturer = if ($_.Manufacturer) { [string]$_.Manufacturer } else { 'Unknown' }
        $model = if ($_.Model) { [string]$_.Model } else { 'Unknown' }
        $firmware = if ($_.FirmwareVersion) { [string]$_.FirmwareVersion } else { 'Unknown' }
        "$manufacturer$([char]31)$model$([char]31)$firmware"
    })
    $firmwareReport = foreach ($group in $firmwareGroups) {
        $parts = $group.Name -split [char]31, 3
        $successful = @($group.Group | Where-Object {
            $_.CollectionStatus -in @('Collected', 'Partial') -and $_.LastSuccessfulCollectionAt
        } | Sort-Object LastSuccessfulCollectionAt -Descending)
        [pscustomobject][ordered]@{
            Manufacturer = $parts[0]
            Model = $parts[1]
            FirmwareVersion = $parts[2]
            DeviceCount = $group.Count
            Devices = (@($group.Group | ForEach-Object { $_.DeviceName } | Sort-Object -Unique) -join ', ')
            DeviceGroup = (@($group.Group | ForEach-Object { $_.DeviceGroup } | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
            LastSuccessfulCollectionAt = if ($successful.Count -gt 0) { $successful[0].LastSuccessfulCollectionAt } else { $null }
        }
    }

    $hardwareReport = foreach ($record in $records) {
        [pscustomobject][ordered]@{
            DeviceName = $record.DeviceName
            IPAddress = $record.IPAddress
            Manufacturer = $record.Manufacturer
            Model = $record.Model
            DeviceType = $record.DeviceType
            HardwareRevision = $record.HardwareRevision
            SerialNumber = $record.SerialNumber
            Components = (@($record.Components | ForEach-Object {
                $fields = @(
                    (Get-WUGInventoryPropertyValue -InputObject $_ -Name 'Name')
                    (Get-WUGInventoryPropertyValue -InputObject $_ -Name 'Manufacturer')
                    (Get-WUGInventoryPropertyValue -InputObject $_ -Name 'Model')
                    (Get-WUGInventoryPropertyValue -InputObject $_ -Name 'FirmwareVersion')
                    (Get-WUGInventoryPropertyValue -InputObject $_ -Name 'SerialNumber')
                ) |
                    Where-Object { -not [string]::IsNullOrWhiteSpace([string]$_) }
                $fields -join ' '
            } | Where-Object { $_ }) -join ' | ')
            DeviceGroup = $record.DeviceGroup
            CollectionStatus = $record.CollectionStatus
        }
    }

    $otReport = @($records | Where-Object { $_.Classification -eq 'OT' } | ForEach-Object {
        [pscustomobject][ordered]@{
            DeviceName = $_.DeviceName
            IPAddress = $_.IPAddress
            Manufacturer = $_.Manufacturer
            ProductFamily = $_.ProductFamily
            Model = $_.Model
            FirmwareVersion = $_.FirmwareVersion
            SerialNumber = $_.SerialNumber
            HardwareRevision = $_.HardwareRevision
            Classification = $_.Classification
            ManagementProtocol = $_.ManagementProtocol
            CollectionStatus = $_.CollectionStatus
            LastSuccessfulCollectionAt = $_.LastSuccessfulCollectionAt
            DeviceGroup = $_.DeviceGroup
        }
    })

    $syncReport = foreach ($record in $records) {
        foreach ($attribute in @('Manufacturer', 'Model', 'FirmwareVersion', 'SerialNumber', 'HardwareRevision')) {
            $collected = $record.PSObject.Properties[$attribute]
            $value = if ($collected) { $collected.Value } else { $null }
            $existing = $null
            if ($record.NativeInventory) {
                $native = $record.NativeInventory.PSObject.Properties[$attribute]
                if ($native) { $existing = $native.Value }
            }
            $sync = @($record.Synchronization | Where-Object { $_.CollectedAttribute -eq $attribute } | Select-Object -First 1)
            $syncStatus = if ($sync.Count -gt 0) { [string](Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'SynchronizationStatus') } else { $null }
            $targetNativeField = if ($sync.Count -gt 0) { Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'TargetNativeField' } else { $null }
            $verifiedValue = if ($sync.Count -gt 0) { Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'VerifiedNativeValue' } else { $null }
            $verified = if ($sync.Count -gt 0) { Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'Verified' } else { $false }
            $syncError = if ($sync.Count -gt 0) { Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'Error' } else { $null }
            $syncTimestamp = if ($sync.Count -gt 0) { Get-WUGInventoryPropertyValue -InputObject $sync[0] -Name 'LastSynchronizationTimestamp' } else { $null }
            $state = if ($syncStatus) {
                $requestedState = $syncStatus
                if ($requestedState -eq 'Synchronized') {
                    $isVerified = $verified -eq $true -and $targetNativeField -and
                        $null -ne $value -and [string]$verifiedValue -ceq [string]$value
                    if ($isVerified) { 'Synchronized' } else { 'Update Pending' }
                } else {
                    $requestedState
                }
            } elseif ($record.CollectionStatus -in @('Failed', 'Unavailable', 'Unsupported')) {
                'Collection Unavailable'
            } elseif ($null -eq $value -or [string]::IsNullOrWhiteSpace([string]$value)) {
                'Collection Unavailable'
            } else {
                'Native Field Not Writable'
            }
            [pscustomobject][ordered]@{
                DeviceName = $record.DeviceName
                IPAddress = $record.IPAddress
                CollectedAttribute = $attribute
                CollectedValue = $value
                ExistingNativeValue = $existing
                TargetNativeField = $targetNativeField
                SynchronizationStatus = $state
                LastSynchronizationTimestamp = $syncTimestamp
                Error = if ($syncError) { $syncError } elseif ($state -eq 'Native Field Not Writable') { 'No verified native inventory write mapping is configured.' } elseif ($syncStatus -eq 'Synchronized' -and $state -ne 'Synchronized') { 'The native field update has not been verified against the collected value.' } else { $null }
                DeviceGroup = $record.DeviceGroup
            }
        }
    }

    $attributeSyncReport = foreach ($record in $records) {
        $recordSync = Get-WUGInventoryPropertyValue -InputObject $record -Name 'AttributeSynchronization'
        foreach ($sync in @($recordSync | Where-Object { $null -ne $_ })) {
            [pscustomobject][ordered]@{
                DeviceId = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'DeviceId'
                DeviceName = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'DeviceName'
                IPAddress = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'IPAddress'
                DeviceGroup = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'DeviceGroup'
                CollectedAttribute = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'CollectedAttribute'
                CollectedValue = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'CollectedValue'
                TargetStorage = 'WUG Device Attribute'
                TargetAttributeName = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'TargetAttributeName'
                ExistingAttributeValue = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'ExistingAttributeValue'
                VerifiedAttributeValue = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'VerifiedAttributeValue'
                Verified = (Get-WUGInventoryPropertyValue -InputObject $sync -Name 'Verified') -eq $true
                SynchronizationStatus = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'SynchronizationStatus'
                LastSynchronizationTimestamp = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'LastSynchronizationTimestamp'
                Error = Get-WUGInventoryPropertyValue -InputObject $sync -Name 'Error'
            }
        }
    }

    [pscustomobject][ordered]@{
        Overview = $records
        Completeness = @(
            [pscustomobject][ordered]@{ Metric = 'Total monitored devices'; Count = $total; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { 100 } else { 0 } }
        ) + @($completeness) + @(
            [pscustomobject][ordered]@{ Metric = 'Devices with incomplete inventory'; Count = $incomplete; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round(($incomplete / $total) * 100, 2) } else { 0 } },
            [pscustomobject][ordered]@{ Metric = 'Devices with unsuccessful inventory collection'; Count = $failed + $unavailable; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round((($failed + $unavailable) / $total) * 100, 2) } else { 0 } },
            [pscustomobject][ordered]@{ Metric = 'Devices with failed collection'; Count = $failed; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round(($failed / $total) * 100, 2) } else { 0 } },
            [pscustomobject][ordered]@{ Metric = 'Devices with unavailable inventory data'; Count = $unavailable; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round(($unavailable / $total) * 100, 2) } else { 0 } },
            [pscustomobject][ordered]@{ Metric = 'Devices with partial collection'; Count = $partial; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round(($partial / $total) * 100, 2) } else { 0 } },
            [pscustomobject][ordered]@{ Metric = 'Devices with unsupported collection'; Count = $unsupported; ScopeDeviceCount = $total; Percentage = if ($total -gt 0) { [Math]::Round(($unsupported / $total) * 100, 2) } else { 0 } }
        )
        Firmware = @($firmwareReport)
        Hardware = @($hardwareReport)
        OT = $otReport
        Synchronization = @($syncReport)
        AttributeSynchronization = @($attributeSyncReport)
    }
}

function Export-WUGInventoryReports {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Inventory,
        [Parameter(Mandatory)][ValidateNotNullOrEmpty()][string]$OutputPath,
        [switch]$Offline
    )

    if ($Inventory.Count -eq 0) { throw 'Inventory is empty; refusing to generate misleading empty reports.' }
    if (-not (Test-Path -LiteralPath $OutputPath -PathType Container)) {
        $null = New-Item -ItemType Directory -Path $OutputPath -Force -ErrorAction Stop
    }
    $reports = Join-Path $PSScriptRoot '..\reports'
    $renderer = Join-Path $reports 'Export-DynamicDashboardHtml.ps1'
    if (-not (Get-Command Export-DynamicDashboardHtml -ErrorAction SilentlyContinue)) {
        if (-not (Test-Path -LiteralPath $renderer -PathType Leaf)) { throw "Shared dashboard renderer not found: $renderer" }
        . $renderer
    }

    $data = Get-WUGInventoryReportData -Inventory $Inventory
    $encoding = [System.Text.UTF8Encoding]::new($true)
    $jsonPath = Join-Path $OutputPath 'Inventory-Data.json'
    [System.IO.File]::WriteAllText($jsonPath, ($data | ConvertTo-Json -Depth 12), $encoding)
    $data.Overview | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-Overview.csv') -NoTypeInformation -Encoding UTF8
    $data.Firmware | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-Firmware.csv') -NoTypeInformation -Encoding UTF8
    $data.Hardware | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-Hardware.csv') -NoTypeInformation -Encoding UTF8
    $data.Synchronization | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-Synchronization.csv') -NoTypeInformation -Encoding UTF8
    if ($data.AttributeSynchronization.Count -gt 0) {
        $data.AttributeSynchronization | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-Attribute-Synchronization.csv') -NoTypeInformation -Encoding UTF8
    }

    $dashboards = @(
        @{ Name = 'Inventory-Overview'; Title = 'IT/OT Asset Inventory'; Rows = $data.Overview; Cards = @('CollectionStatus', 'Manufacturer', 'Model', 'DeviceGroup', 'Classification') },
        @{ Name = 'Inventory-Completeness'; Title = 'Inventory Completeness'; Rows = $data.Completeness; Cards = @('Metric') },
        @{ Name = 'Inventory-Firmware'; Title = 'Firmware Inventory'; Rows = $data.Firmware; Cards = @('Manufacturer', 'Model', 'DeviceGroup') },
        @{ Name = 'Inventory-Hardware'; Title = 'Hardware Inventory'; Rows = $data.Hardware; Cards = @('Manufacturer', 'Model', 'DeviceType', 'DeviceGroup') },
        @{ Name = 'Inventory-Synchronization'; Title = 'Native Inventory Synchronization'; Rows = $data.Synchronization; Cards = @('SynchronizationStatus', 'CollectedAttribute', 'DeviceGroup') },
        @{ Name = 'Inventory-Attribute-Synchronization'; Title = 'WUG Device Attribute Synchronization'; Rows = $data.AttributeSynchronization; Cards = @('SynchronizationStatus', 'CollectedAttribute', 'DeviceGroup') }
    )
    if ($data.OT.Count -gt 0) {
        $dashboards += @{ Name = 'Inventory-OT'; Title = 'OT Asset Inventory'; Rows = $data.OT; Cards = @('Manufacturer', 'DeviceGroup', 'CollectionStatus') }
        $data.OT | Export-Csv -LiteralPath (Join-Path $OutputPath 'Inventory-OT.csv') -NoTypeInformation -Encoding UTF8
    }

    $generated = [System.Collections.Generic.List[string]]::new()
    foreach ($dashboard in $dashboards) {
        if ($dashboard.Rows.Count -eq 0) { continue }
        $path = Join-Path $OutputPath "$($dashboard.Name).html"
        $parameters = @{
            Data = $dashboard.Rows
            OutputPath = $path
            ReportTitle = $dashboard.Title
            CardField = $dashboard.Cards
            ExportPrefix = $dashboard.Name
            ErrorAction = 'Stop'
        }
        if ($Offline) { $parameters.Offline = $true }
        $null = Export-DynamicDashboardHtml @parameters
        $generated.Add($path)
    }

    [pscustomobject][ordered]@{
        DataPath = $jsonPath
        OverviewCsvPath = Join-Path $OutputPath 'Inventory-Overview.csv'
        AttributeSynchronizationCsvPath = if ($data.AttributeSynchronization.Count -gt 0) { Join-Path $OutputPath 'Inventory-Attribute-Synchronization.csv' } else { $null }
        DashboardPaths = @($generated)
        ScopeDeviceCount = $Inventory.Count
        CollectionPipeline = 'SNMP system and ENTITY-MIB'
    }
}
